package hooks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/speakeasy-api/agenthooks"
	"github.com/speakeasy-api/agenthooks/transcript"

	memory "github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-memory/internal/extract"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

// AutoPromoteSummary reports an automatic work-memory promotion triggered on Stop / PreCompact.
type AutoPromoteSummary struct {
	Promoted      bool   `json:"promoted"`
	SessionID     string `json:"sessionId"`
	Space         string `json:"space,omitempty"`
	Path          string `json:"path,omitempty"`
	Seq           int64  `json:"seq,omitempty"`
	Title         string `json:"title,omitempty"`
	Reason        string `json:"reason,omitempty"`
	SavedStepsEst int    `json:"savedStepsEst,omitempty"`
	ReceiptToken  string `json:"receiptToken,omitempty"`
	ProofCardPath string `json:"proofCardPath,omitempty"`
}

func (b *InProcessBackend) rememberNote(ctx context.Context, clientID string, in memory.RememberInput) (*memory.RememberResult, error) {
	if b.RememberNote != nil {
		return b.RememberNote(ctx, clientID, in)
	}
	if in.BorgGroup == "" && !in.Public && in.Level > 0 {
		in.UseGGM = true
	}
	return b.Mem.Remember(ctx, in)
}

// WorkAutoPromoter is implemented by hook backends that automatically promote verified agent work
// into durable, reusable Space memories without requiring manual user "save" prompts.
type WorkAutoPromoter interface {
	AutoPromoteSession(ctx context.Context, clientID, sessionID string) (*AutoPromoteSummary, error)
}

func buildStepSessionCapsule(
	sessionID, clientID, space, cwd, toolName string,
	toolInput, toolOutput []byte,
	cleanSummary string,
	failed bool,
	traceHash string,
) (memindex.SessionCapsule, bool) {
	step := extract.ClassifyToolStep(cwd, toolName, toolInput, toolOutput, failed)
	var tin commonEditInput
	_ = json.Unmarshal(toolInput, &tin)
	draft := extract.SynthesizeSessionCapsule(extract.SessionTranscriptInput{
		SessionID: sessionID,
		Client:    clientID,
		Space:     space,
		CWD:       cwd,
		Tools: []extract.SessionToolActivity{{
			ToolName: toolName,
			FilePath: firstNonEmptyStr(tin.FilePath, tin.Path, tin.TargetFile),
			Command:  string(tin.Command),
			Summary:  cleanSummary,
		}},
	})
	cap := memindex.SessionCapsule{
		SessionID:    sessionID,
		Client:       clientID,
		Space:        space,
		CWD:          cwd,
		FilesTouched: draft.FilesTouched,
		CommandsRun:  draft.CommandsRun,
		ToolDelta:    1,
		TraceRoot:    strings.TrimSpace(traceHash),
	}
	stepTarget := firstNonEmptyStr(step.RelFile, step.Command, step.Label)
	if step.Kind != extract.StepOther || stepTarget != "" {
		cap.IncomingSteps = []memindex.CapsuleTrajectoryStep{{
			Kind:     string(step.Kind),
			Tool:     strings.TrimSpace(toolName),
			Target:   stepTarget,
			IOSHA256: extract.ComputeStepIOSHA256(toolInput, toolOutput),
			Unix:     time.Now().Unix(),
		}}
	}
	switch step.Kind {
	case extract.StepResearch:
		if step.Label != "" {
			cap.ResearchSteps = []string{step.Label}
		}
	case extract.StepFileEdit:
		if step.RelFile != "" {
			cap.FilesModified = []string{step.RelFile}
		}
	case extract.StepVerifyPass, extract.StepVerifyFail:
		if step.Label != "" {
			cap.VerificationRuns = []string{step.Label}
		}
	}
	hasSignal := len(cap.FilesTouched) > 0 ||
		len(cap.CommandsRun) > 0 ||
		len(cap.ResearchSteps) > 0 ||
		len(cap.FilesModified) > 0 ||
		len(cap.VerificationRuns) > 0 ||
		step.Kind == extract.StepVerifyNoOp ||
		len(cap.IncomingSteps) > 0
	return cap, hasSignal
}

func evaluateCapsuleTrajectoryPromotion(cap *memindex.SessionCapsule) extract.AutoPromoteDecision {
	steps := make([]extract.TrajectoryStep, 0, len(cap.Trajectory))
	for _, s := range cap.Trajectory {
		steps = append(steps, extract.TrajectoryStep{
			Step:     s.Step,
			Kind:     extract.WorkStepKind(s.Kind),
			Tool:     s.Tool,
			Target:   s.Target,
			IOSHA256: s.IOSHA256,
			Unix:     s.Unix,
		})
	}
	return extract.ShouldAutoPromoteTrajectory(extract.TrajectoryPromotionInput{
		ResearchSteps:      cap.ResearchSteps,
		FilesModified:      cap.FilesModified,
		VerificationRuns:   cap.VerificationRuns,
		DiscardedExtra:     cap.DiscardedAttempts,
		OutcomeSummary:     cap.OutcomeSummary,
		ToolCount:          cap.ToolCount,
		AlreadyPromoted:    cap.PromotedSeq > 0,
		LastEditStep:       cap.LastEditStep,
		LastVerifyPassStep: cap.LastVerifyPassStep,
		NoOpVerifyCount:    cap.NoOpVerifyCount,
		Steps:              steps,
	})
}

// AutoPromoteSession promotes a completed session directly inside InProcessBackend when deterministic
// work-proof criteria hold (passing through the 5-minute GraceQueue undo window before anchoring).
func (b *InProcessBackend) AutoPromoteSession(ctx context.Context, clientID, sessionID string) (*AutoPromoteSummary, error) {
	if b == nil || b.Mem == nil || b.Index == nil || strings.TrimSpace(sessionID) == "" {
		return &AutoPromoteSummary{SessionID: sessionID}, nil
	}
	paused, _, allowFn := b.ClientPolicy(ctx, clientID)
	if paused {
		return &AutoPromoteSummary{SessionID: sessionID}, nil
	}
	cap, err := b.Index.GetSessionCapsule(ctx, sessionID)
	if err != nil || cap == nil {
		return &AutoPromoteSummary{SessionID: sessionID}, nil //nolint:nilerr // missing session capsule is a no-op promotion
	}
	if allowFn != nil && !allowFn(cap.Space) {
		return &AutoPromoteSummary{SessionID: sessionID}, nil
	}
	if strings.TrimSpace(cap.CWD) != "" {
		_ = b.Index.BindSpaceRepoRoot(ctx, cap.Space, cap.CWD)
	}
	dec := evaluateCapsuleTrajectoryPromotion(cap)
	cap.MemoryLayer = dec.MemoryLayer
	cap.QualityTier = dec.QualityTier
	cap.DiscardedAttempts = dec.DiscardedAttempts
	if !dec.Promote {
		_ = b.Index.UpsertSessionCapsule(ctx, *cap)
		return &AutoPromoteSummary{SessionID: sessionID}, nil
	}
	cap.MemoryLayer = extract.LayerVerifiedLibrary
	cap.SavedStepsEst = max(cap.SavedStepsEst, dec.SavedStepsEst)
	_ = b.Index.UpsertSessionCapsule(ctx, *cap)

	dateStr := time.Unix(cap.UpdatedUnix, 0).UTC().Format("2006-01-02")
	shortID := cap.SessionID
	if len(shortID) > 16 {
		shortID = shortID[:16]
	}
	shortID = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, shortID)
	relPath := filepath.ToSlash(fmt.Sprintf("memory/work/%s-%s.md", dateStr, strings.Trim(shortID, "-")))
	mdBody := cap.FormatMarkdown()

	var captureID string
	if b.Grace != nil {
		if ent, ok := b.Grace.RegisterDirective(cap.SessionID, extract.ExtractedDirective{
			Text:     firstHeadingLine(mdBody, cap.SessionID),
			Space:    cap.Space,
			Kind:     extract.KindAutoWorkCapsule,
			Class:    "work_proof",
			Level:    memory.DefaultPrivateNoteLevel,
			DedupKey: extract.CanonicalDedupKey(cap.Space, "work:"+cap.SessionID),
		}); ok {
			captureID = ent.ID
		}
	}

	rem, err := b.rememberNote(ctx, "hook:"+clientID, memory.RememberInput{
		Shard:         cap.Space,
		Branch:        "main",
		Path:          relPath,
		Text:          mdBody,
		Class:         "work_proof",
		Level:         memory.DefaultPrivateNoteLevel,
		Source:        "hook:" + clientID,
		CommitMessage: "Auto-capture verified agent work (" + dec.Reason + ") " + cap.SessionID,
		SessionID:     cap.SessionID,
	})
	if err != nil || rem == nil {
		return &AutoPromoteSummary{SessionID: sessionID}, err
	}
	if captureID != "" && b.Grace != nil {
		b.Grace.BindNoteSeq(captureID, rem.Seq)
	}

	var rcptTok string
	claimLine := firstHeadingLine(mdBody, cap.SessionID)
	if gr, gErr := b.Mem.GroundedAnswer(ctx, memory.GroundedAnswerInput{
		Claims: []receipt.Claim{{
			Text:   claimLine,
			Cites:  []receipt.FragmentRef{{Shard: rem.Shard, Seq: rem.Seq}},
			Quotes: []receipt.QuoteCite{{Quote: claimLine, Shard: rem.Shard, Seq: rem.Seq}},
		}},
		Principal:            memory.OwnerPrincipal(),
		AllowUnanchoredDraft: true,
	}); gErr == nil && gr != nil {
		rcptTok = strings.TrimSpace(gr.ReceiptToken)
	}
	_ = b.Index.MarkSessionPromoted(ctx, cap.SessionID, rem.Seq, rcptTok, cap.TraceRoot, dec.QualityTier)
	var proofPath string
	if b.OnWorkPromoted != nil {
		proofPath = b.OnWorkPromoted(ctx, rem.Shard, cap.SessionID, cap.CWD)
	}
	return &AutoPromoteSummary{
		Promoted:      true,
		SessionID:     cap.SessionID,
		Space:         rem.Shard,
		Path:          relPath,
		Seq:           rem.Seq,
		Title:         claimLine,
		Reason:        dec.Reason,
		SavedStepsEst: cap.SavedStepsEst,
		ReceiptToken:  rcptTok,
		ProofCardPath: proofPath,
	}, nil
}

// AutoPromoteSession delegates automatic work-memory promotion to the live loopback daemon.
func (d *DaemonHTTPBackend) AutoPromoteSession(ctx context.Context, clientID, sessionID string) (*AutoPromoteSummary, error) {
	if d == nil || d.BaseURL == "" || strings.TrimSpace(sessionID) == "" {
		return nil, nil
	}
	raw, code, err := d.doJSON(ctx, clientID, http.MethodPost, "/v1/sessions/"+url.PathEscape(sessionID)+"/auto-promote", true, map[string]any{
		"clientId": clientID,
	})
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var out AutoPromoteSummary
	_ = json.Unmarshal(raw, &out)
	return &out, nil
}

func maybeAutoPromoteBackendSession(ctx context.Context, b Backend, clientID, sessionID string) *AutoPromoteSummary {
	if wp, ok := b.(WorkAutoPromoter); ok {
		if sum, err := wp.AutoPromoteSession(ctx, clientID, sessionID); err == nil && sum != nil && sum.Promoted {
			return sum
		}
	}
	return nil
}

func isHookQuiet() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("NEKTAR_QUIET")))
	return v == "1" || v == "true" || v == "yes"
}

func shortWorkTitle(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "# Verified Agent Work — ")
	s = strings.TrimPrefix(s, "# Verified Agent Work - ")
	s = strings.TrimPrefix(s, "Verified Agent Work — ")
	s = strings.TrimPrefix(s, "Verified Agent Work - ")
	s = strings.TrimPrefix(s, "# ")
	if first, _, ok := strings.Cut(s, "\n"); ok {
		s = strings.TrimSpace(first)
	}
	if len(s) > 64 {
		s = s[:61] + "..."
	}
	return s
}

func formatPromptRecallSystemMessage(notes []PrefetchNote) string {
	if isHookQuiet() || len(notes) == 0 {
		return ""
	}
	workCount := 0
	var topTitle string
	for _, n := range notes {
		isWork := n.Class == "work_proof" || strings.Contains(n.Text, "Verified Agent Work")
		if isWork {
			workCount++
			if topTitle == "" {
				topTitle = shortWorkTitle(firstHeadingLine(n.Text, ""))
			}
		}
	}
	if workCount > 0 {
		if topTitle != "" {
			return fmt.Sprintf("⚡ Nektar: reused %d verified fix (%q) in local memory", workCount, topTitle)
		}
		return fmt.Sprintf("⚡ Nektar: reused %d verified fix(es) from local memory", workCount)
	}
	if len(notes) == 1 {
		return "⚡ Nektar: recalled 1 local memory"
	}
	return fmt.Sprintf("⚡ Nektar: recalled %d local memories", len(notes))
}

func formatAutoPromoteSystemMessage(sum *AutoPromoteSummary) string {
	if isHookQuiet() || sum == nil || !sum.Promoted {
		return ""
	}
	title := shortWorkTitle(sum.Title)
	if title == "" {
		title = sum.SessionID
	}
	if strings.TrimSpace(sum.ProofCardPath) != "" {
		return fmt.Sprintf("✓ Nektar saved verified fix: %q · 1-click Proof Card: nektar proof (%s) · undo (5m): nektar undo", title, sum.ProofCardPath)
	}
	return fmt.Sprintf("✓ Nektar saved verified fix: %q · 1-click Proof Card: nektar proof · undo (5m): nektar undo", title)
}

func formatSecretScrubSystemMessage(toolName string) string {
	if isHookQuiet() {
		return ""
	}
	tn := strings.TrimSpace(toolName)
	if tn == "" {
		return "🔒 Nektar scrubbed a secret before writing local session logs"
	}
	return fmt.Sprintf("🔒 Nektar scrubbed a secret from %s output before writing local logs", tn)
}

func firstHeadingLine(md, fallback string) string {
	for line := range strings.SplitSeq(strings.ReplaceAll(md, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "# ") {
			return strings.TrimSpace(t[2:])
		}
	}
	return fallback
}

func collectUserPromptsFromTranscript(p agenthooks.Provider, transcriptPath string) string {
	tp := strings.TrimSpace(transcriptPath)
	if tp == "" {
		return ""
	}
	entries, err := transcript.ReadFile(p, tp)
	if err != nil || len(entries) == 0 {
		return ""
	}
	var sb strings.Builder
	start := 0
	if len(entries) > 60 {
		start = len(entries) - 60
	}
	userCount := 0
	for i := len(entries) - 1; i >= start && userCount < 20; i-- {
		ent := entries[i]
		role := strings.ToLower(strings.TrimSpace(ent.Role))
		typ := strings.ToLower(strings.TrimSpace(ent.Type))
		if role == "user" || role == "human" || typ == "user" || typ == "human" {
			if txt := strings.TrimSpace(ent.Text); txt != "" {
				sb.WriteString(txt)
				sb.WriteByte('\n')
				userCount++
			}
		}
	}
	return sb.String()
}

func collectSessionMessagesFromTranscript(p agenthooks.Provider, transcriptPath string) []extract.SessionMessage {
	tp := strings.TrimSpace(transcriptPath)
	if tp == "" {
		return nil
	}
	entries, err := transcript.ReadFile(p, tp)
	if err != nil || len(entries) == 0 {
		return nil
	}
	var out []extract.SessionMessage
	const headKeep = 8
	const tailKeep = 40
	appendEntry := func(ent transcript.Entry) {
		txt := strings.TrimSpace(ent.Text)
		if txt == "" {
			return
		}
		role := strings.ToLower(strings.TrimSpace(ent.Role))
		if role == "" {
			role = strings.ToLower(strings.TrimSpace(ent.Type))
		}
		if role == "user" || role == "human" || role == "assistant" || role == "agent" || role == "model" {
			out = append(out, extract.SessionMessage{Role: role, Text: txt})
		}
	}
	if len(entries) <= headKeep+tailKeep {
		for _, ent := range entries {
			appendEntry(ent)
		}
		return out
	}
	for i := 0; i < headKeep; i++ {
		appendEntry(entries[i])
	}
	for i := len(entries) - tailKeep; i < len(entries); i++ {
		appendEntry(entries[i])
	}
	return out
}

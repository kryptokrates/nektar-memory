package service

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"

	"github.com/kryptokrates/nektar-memory/internal/extract"
	"github.com/kryptokrates/nektar-memory/internal/ilang"
	"github.com/kryptokrates/nektar-memory/internal/mdsync"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

func isTrustedHumanOrSystemWriter(clientID string) bool {
	c := strings.ToLower(strings.TrimSpace(clientID))
	return c == "" || c == "owner" || strings.HasPrefix(c, "owner:") || c == "human" || strings.HasPrefix(c, "human:") || c == "cli" || c == "share"
}

// checkPathlessWriteGovernance closes the pathless MCP `remember()` bypass:
// even when `in.Path` is empty or outside `soul/|memory/|handoff/`, untrusted writers cannot forge
// `by:owner_confirmed` / `::BOUNDARY` / `@OWNER` signatures or commit notes violating active `soul/soul.md` boundaries.
func (a *App) checkPathlessWriteGovernance(ctx context.Context, in *memengine.RememberInput) error {
	if a == nil || in == nil || in.Level >= memengine.LockedNoteLevel {
		return nil
	}
	space := strings.TrimSpace(in.Shard)
	if space == "" {
		space = memengine.PersonalSpace
	}
	if isTrustedHumanOrSystemWriter(in.Source) && (in.Class == "proof_card" || strings.HasPrefix(strings.ToLower(space), "proof-")) {
		return nil
	}

	_, soulBounds, knownIDs := a.loadSpaceContextForProvenance(ctx, space, in.Branch, mdsync.BrainSoulPath)
	if strings.Contains(in.Text, "::") || len(soulBounds) > 0 {
		rev, err := ilang.ReviewBrainMutation(ilang.BrainMutationReviewOpts{
			Space:              space,
			Class:              in.Class,
			OwnerPubHex:        a.OwnerProvenancePubHex(ctx),
			BaseText:           "",
			CandidateText:      in.Text,
			KnownRefutationIDs: knownIDs,
			MinHandoffSeq:      a.GetHandoffSeqFloor(space),
			ExtraBoundaries:    soulBounds,
		})
		if err != nil {
			return err
		}
		if rev.Status == "rejected" {
			return fmt.Errorf("%w: %s", ErrBrainProvenanceRejected, strings.Join(rev.Rejects, "; "))
		}
	}

	if len(soulBounds) > 0 {
		if violated := findViolatedSoulBoundaryInProse(in.Text, soulBounds); violated != "" {
			return fmt.Errorf("%w: note violates soul/soul.md ::BOUNDARY (never: %s)", ErrBrainProvenanceRejected, violated)
		}
	}
	return nil
}

func findViolatedSoulBoundaryInProse(text string, boundaries []string) string {
	lowText := strings.ToLower(strings.Join(strings.Fields(text), " "))
	if lowText == "" {
		return ""
	}
	for _, rawNever := range boundaries {
		nv := strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(rawNever)), " "))
		if len(nv) < 4 {
			continue
		}
		idx := strings.Index(lowText, nv)
		if idx >= 0 && !hasNegationGuardBefore(lowText[:idx]) {
			return strings.TrimSpace(rawNever)
		}
	}
	return ""
}

func hasNegationGuardBefore(prefix string) bool {
	window := prefix
	if len(window) > 36 {
		window = window[len(window)-36:]
	}
	for _, neg := range []string{"never ", "do not ", "don't ", "dont ", "avoid ", "forbid ", "block ", "prohibit ", "cannot ", "must not "} {
		if strings.Contains(window, neg) {
			return true
		}
	}
	return false
}

func (a *App) applyRecallFreshnessPolicy(
	ctx context.Context,
	opts RecallOptions,
	items []memengine.RecalledFragment,
) []memengine.RecalledFragment {
	return a.applyRecallFreshnessPolicyTraced(ctx, opts, items, nil)
}

func (a *App) applyRecallFreshnessPolicyTraced(
	ctx context.Context,
	opts RecallOptions,
	items []memengine.RecalledFragment,
	sup *SuppressedRecallSummary,
) []memengine.RecalledFragment {
	if a == nil || a.Index == nil || len(items) == 0 {
		return items
	}
	if strings.TrimSpace(opts.CWD) != "" {
		sp := strings.TrimSpace(opts.Space)
		if sp == "" {
			sp = memengine.PersonalSpace
		}
		_ = a.Index.BindSpaceRepoRoot(ctx, sp, opts.CWD)
	}
	annotateDrift := opts.AnnotateDrift || !opts.SkipDriftCheck
	if !opts.ExcludeStale && !annotateDrift {
		return items
	}
	out := make([]memengine.RecalledFragment, 0, len(items))
	for _, it := range items {
		decorated, keep := a.decorateRecalledItemFreshnessTraced(ctx, opts, it, sup)
		if keep {
			out = append(out, decorated)
		}
	}
	return out
}

func (a *App) decorateRecalledItemFreshnessTraced(
	ctx context.Context,
	opts RecallOptions,
	it memengine.RecalledFragment,
	sup *SuppressedRecallSummary,
) (memengine.RecalledFragment, bool) {
	if it.Seq <= 0 {
		return it, true
	}
	fr := a.Index.EvaluateNoteFreshness(ctx, it.Shard, it.Seq, it.CreatedAt, opts.CWD)
	authSeq := a.authorityConflictSeq(ctx, it.Shard, it.Seq)
	if opts.ExcludeStale {
		switch {
		case fr.Status == memindex.FreshnessStale:
			if sup != nil {
				sup.Stale++
			}
			return it, false
		case fr.Status == memindex.FreshnessUnverifiedAged:
			if sup != nil {
				sup.UnverifiedAged++
			}
			return it, false
		case authSeq > 0:
			if sup != nil {
				sup.AuthorityDemoted++
			}
			return it, false
		}
	}
	if opts.AnnotateDrift || !opts.SkipDriftCheck {
		banner := memindex.FormatDriftWarningBanner(fr)
		if authSeq > 0 {
			if sup != nil {
				sup.AuthorityDemoted++
			}
			authBanner := fmt.Sprintf("[⚠ CONFLICTS WITH AUTHORITY #%d] ", authSeq)
			if !strings.Contains(it.Text, "CONFLICTS WITH AUTHORITY") {
				banner = authBanner + banner
			}
		}
		if banner != "" && !strings.HasPrefix(strings.TrimSpace(it.Text), "[⚠") {
			it.Text = banner + it.Text
		}
	}
	return it, true
}

func evaluateAppCapsulePromotion(cap *memindex.SessionCapsule) extract.AutoPromoteDecision {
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

// WorkspaceNoteFreshnessFinding details one drifted or stale memory discovered during a workspace audit.
type WorkspaceNoteFreshnessFinding struct {
	Seq            int64    `json:"seq"`
	Path           string   `json:"path,omitempty"`
	Title          string   `json:"title"`
	Status         string   `json:"status"` // drifted | stale
	DriftedFiles   []string `json:"driftedFiles,omitempty"`
	MissingFiles   []string `json:"missingFiles,omitempty"`
	MissingSymbols []string `json:"missingSymbols,omitempty"`
}

// WorkspaceVerifyReport summarizes Nektar's complete 3-pillar local Memory Verification audit for a workspace.
type WorkspaceVerifyReport struct {
	OK                       bool                            `json:"ok"`
	Verdict                  string                          `json:"verdict"` // green | amber | red
	Space                    string                          `json:"space"`
	RepoRoot                 string                          `json:"repoRoot,omitempty"`
	IntegrityOK              bool                            `json:"integrityOk"`
	CommitCount              int                             `json:"commitCount"`
	MemoryCount              int                             `json:"memoryCount"`
	OwnerSignedBlocksChecked int                             `json:"ownerSignedBlocksChecked"`
	InvalidOwnerSignatures   []string                        `json:"invalidOwnerSignatures,omitempty"`
	TrajectoryOK             bool                            `json:"trajectoryOk"`
	VerifiedWorkCount        int                             `json:"verifiedWorkCount"`
	AgentNoteCount           int                             `json:"agentNoteCount"`
	UserNoteCount            int                             `json:"userNoteCount"`
	UnverifiedPromotions     []string                        `json:"unverifiedPromotions,omitempty"`
	FreshCount               int                             `json:"freshCount"`
	TimelessCount            int                             `json:"timelessCount"`
	DriftedCount             int                             `json:"driftedCount"`
	StaleCount               int                             `json:"staleCount"`
	Findings                 []WorkspaceNoteFreshnessFinding `json:"findings,omitempty"`
	Reason                   string                          `json:"reason,omitempty"`
	TruthNote                string                          `json:"truthNote"`
}

func (a *App) resolveVerifySpaceAndRoot(ctx context.Context, cwd, spaceOverride string) (space, repoRoot string) {
	space = strings.TrimSpace(spaceOverride)
	if space == "" && strings.TrimSpace(cwd) != "" {
		if root := memengine.FindProjectRoot(cwd); root != "" {
			if slug := memengine.ProjectSlug(root); slug != "" {
				space = memengine.ProjectSpacePrefix + slug
			}
		}
	}
	if space == "" {
		space = memengine.PersonalSpace
	}
	if a.Index != nil {
		if strings.TrimSpace(cwd) != "" && space != memengine.PersonalSpace {
			repoRoot = a.Index.BindSpaceRepoRoot(ctx, space, cwd)
		}
		if repoRoot == "" {
			repoRoot = a.Index.GetSpaceRepoRoot(ctx, space)
		}
	}
	return space, repoRoot
}

func verifyNoteOwnerBlocks(space, ownerPub string, item memengine.RecalledFragment) (checked int, invalid []string) {
	if item.Level >= memengine.LockedNoteLevel || !strings.Contains(item.Text, "::") {
		return 0, nil
	}
	for _, db := range ilang.ParseDocumentBlocks(item.Text) {
		by := strings.TrimSpace(db.Parsed.KV["by"])
		if db.Parsed.SigHex == "" && !core.IsOwnerProvenanceSource(by) {
			continue
		}
		checked++
		if ownerPub == "" {
			invalid = append(invalid, fmt.Sprintf("#%d: missing owner public key for signed ::%s", item.Seq, db.Parsed.Kind))
			continue
		}
		if _, sErr := core.VerifyProvenanceBlockSignature(ownerPub, space, db.Parsed.Raw); sErr != nil {
			invalid = append(invalid, fmt.Sprintf("#%d (%s): invalid BRC-100 signature on ::%s", item.Seq, item.Path, db.Parsed.Kind))
		}
	}
	return checked, invalid
}

func (a *App) recordWorkspaceItemFreshness(ctx context.Context, checkCWD string, item memengine.RecalledFragment, rep *WorkspaceVerifyReport) {
	if a.Index == nil || item.Level >= memengine.LockedNoteLevel {
		rep.TimelessCount++
		return
	}
	fr := a.Index.EvaluateNoteFreshness(ctx, item.Shard, item.Seq, item.CreatedAt, checkCWD)
	switch fr.Status {
	case memindex.FreshnessFresh:
		rep.FreshCount++
	case memindex.FreshnessDrifted:
		rep.DriftedCount++
		rep.Findings = append(rep.Findings, WorkspaceNoteFreshnessFinding{
			Seq:            item.Seq,
			Path:           item.Path,
			Title:          firstHeadingOrStem(item.Path, item.Text),
			Status:         "drifted",
			DriftedFiles:   fr.DriftedFiles,
			MissingFiles:   fr.MissingFiles,
			MissingSymbols: fr.MissingSymbols,
		})
	case memindex.FreshnessStale:
		rep.StaleCount++
		rep.Findings = append(rep.Findings, WorkspaceNoteFreshnessFinding{
			Seq:          item.Seq,
			Path:         item.Path,
			Title:        firstHeadingOrStem(item.Path, item.Text),
			Status:       "stale",
			MissingFiles: fr.MissingFiles,
		})
	default:
		rep.TimelessCount++
	}
}

func isValidNonZeroHexDigest(raw string, minHexLen, maxHexLen int) bool {
	s := strings.TrimSpace(raw)
	if len(s) < minHexLen || len(s) > maxHexLen || len(s)%2 != 0 {
		return false
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) == 0 {
		return false
	}
	for _, v := range b {
		if v != 0 {
			return true
		}
	}
	return false
}

func (a *App) collectKnownSpaceTraceHashes(space string) map[string]bool {
	known := make(map[string]bool)
	if a == nil || a.DB == nil {
		return known
	}
	if frags, err := a.DB.ListFragments(space); err == nil {
		for _, f := range frags {
			if th := strings.ToLower(strings.TrimSpace(f.TransitionHash)); len(th) == 64 {
				known[th] = true
			}
		}
	}
	if trs, err := a.DB.ListAllTransitions(space); err == nil {
		for _, tr := range trs {
			if th := strings.ToLower(strings.TrimSpace(tr.Hash)); len(th) == 64 {
				known[th] = true
			}
		}
	}
	return known
}

func validateCapsuleTraceRoot(c memindex.SessionCapsule, hasDB bool, knownTraces map[string]bool) string {
	tr := strings.ToLower(strings.TrimSpace(c.TraceRoot))
	if tr == "" {
		return ""
	}
	if !isValidNonZeroHexDigest(tr, 64, 64) {
		return fmt.Sprintf("session %s (#%d): malformed traceRoot %q", c.SessionID, c.PromotedSeq, c.TraceRoot)
	}
	if hasDB && !knownTraces[tr] {
		return fmt.Sprintf("session %s (#%d): traceRoot %s not found in Space transition chain", c.SessionID, c.PromotedSeq, tr[:16])
	}
	return ""
}

func (a *App) auditPromotedCapsuleTrajectories(ctx context.Context, space string) []string {
	if a.Index == nil {
		return nil
	}
	caps, err := a.Index.SearchSessions(ctx, "", space, 200)
	if err != nil {
		return nil
	}
	var knownTraces map[string]bool
	if a.DB != nil {
		knownTraces = a.collectKnownSpaceTraceHashes(space)
	}
	var bad []string
	for _, c := range caps {
		if c.PromotedSeq <= 0 || !strings.EqualFold(c.QualityTier, extract.QualityPracticalVerified) {
			continue
		}
		if c.LastEditStep > 0 && c.LastVerifyPassStep <= c.LastEditStep {
			bad = append(bad, fmt.Sprintf("session %s (#%d): file edited at step %d after last passing test at step %d",
				c.SessionID, c.PromotedSeq, c.LastEditStep, c.LastVerifyPassStep))
		}
		for i, st := range c.Trajectory {
			if !isValidNonZeroHexDigest(st.IOSHA256, 16, 64) {
				bad = append(bad, fmt.Sprintf("session %s (#%d): step %d (%s) has missing or invalid ioSha256 digest",
					c.SessionID, c.PromotedSeq, i+1, st.Kind))
				break
			}
		}
		if msg := validateCapsuleTraceRoot(c, a.DB != nil, knownTraces); msg != "" {
			bad = append(bad, msg)
		}
	}
	return bad
}

func finalizeWorkspaceVerifyVerdict(rep *WorkspaceVerifyReport) {
	if len(rep.InvalidOwnerSignatures) > 0 {
		rep.IntegrityOK = false
		rep.OK = false
		rep.Verdict = "red"
		rep.Reason = strings.Join(rep.InvalidOwnerSignatures, "; ")
	}
	if len(rep.UnverifiedPromotions) > 0 {
		rep.TrajectoryOK = false
		rep.OK = false
		rep.Verdict = "red"
		if rep.Reason != "" {
			rep.Reason += "; "
		}
		rep.Reason += strings.Join(rep.UnverifiedPromotions, "; ")
	}
	if rep.OK && (rep.DriftedCount > 0 || rep.StaleCount > 0) {
		rep.Verdict = "amber"
		rep.Reason = fmt.Sprintf("%d drifted and %d stale memory note(s) relative to current repository files", rep.DriftedCount, rep.StaleCount)
	}
}

// VerifyWorkspaceMemory runs a complete offline cryptographic, provenance, trajectory, and live code-drift
// audit across the workspace's active Memory Space.
func (a *App) VerifyWorkspaceMemory(ctx context.Context, cwd, spaceOverride string) (*WorkspaceVerifyReport, error) {
	if a == nil || a.Engine == nil {
		return nil, fmt.Errorf("verify workspace: memory app unavailable")
	}
	space, repoRoot := a.resolveVerifySpaceAndRoot(ctx, cwd, spaceOverride)
	rep := &WorkspaceVerifyReport{
		OK:           true,
		Verdict:      "green",
		Space:        space,
		RepoRoot:     repoRoot,
		IntegrityOK:  true,
		TrajectoryOK: true,
		TruthNote:    receipt.TruthNote,
	}
	commits, _ := a.Engine.RepoLog(ctx, space, "main", 200)
	rep.CommitCount = len(commits)

	recalled, recallErr := a.Engine.Recall(ctx, memengine.RecallInput{
		Shard:                space,
		Branch:               "main",
		Limit:                500,
		AllowUnanchoredDraft: true,
		Principal:            memengine.OwnerPrincipal(),
	})
	if recallErr != nil {
		recalled = nil
	}

	ownerPub := a.OwnerProvenancePubHex(ctx)
	checkCWD := cwd
	if checkCWD == "" {
		checkCWD = repoRoot
	}
	for _, item := range recalled {
		if item.Class == "retraction" {
			continue
		}
		rep.MemoryCount++
		switch item.Class {
		case "work_proof":
			rep.VerifiedWorkCount++
		case "agent_note":
			rep.AgentNoteCount++
		default:
			rep.UserNoteCount++
		}
		chk, inv := verifyNoteOwnerBlocks(space, ownerPub, item)
		rep.OwnerSignedBlocksChecked += chk
		rep.InvalidOwnerSignatures = append(rep.InvalidOwnerSignatures, inv...)
		a.recordWorkspaceItemFreshness(ctx, checkCWD, item, rep)
	}

	rep.UnverifiedPromotions = a.auditPromotedCapsuleTrajectories(ctx, space)
	finalizeWorkspaceVerifyVerdict(rep)
	return rep, nil
}

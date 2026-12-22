package service

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/kryptokrates/nektar-core/archive"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"

	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

type traceStepSummaryMeta struct {
	NektarTrajectoryV1 bool   `json:"nektarTrajectoryV1"`
	Step               int    `json:"step"`
	Kind               string `json:"kind"`
	Tool               string `json:"tool,omitempty"`
	Target             string `json:"target,omitempty"`
	IOSHA256           string `json:"ioSha256,omitempty"`
}

// traceSessionEndMeta is the signed terminal completeness manifest written as a `session_end`
// CanonicalTransition at the close of an exported trajectory to defeat prefix-truncation attacks.
type traceSessionEndMeta struct {
	NektarTrajectoryEndV1 bool   `json:"nektarTrajectoryEndV1"`
	TotalSteps            int    `json:"totalSteps"`
	LastStepSeq           int    `json:"lastStepSeq"`
	TerminalState         string `json:"terminalState"` // closed | interrupted
	InterruptionCount     int    `json:"interruptionCount,omitempty"`
}

// TrajectoryCompletenessReport describes whether an exported Proof Card trajectory was
// cryptographically closed with a signed `session_end` terminal trace.
type TrajectoryCompletenessReport struct {
	Completeness      string `json:"completeness"` // sealed_complete | sealed_interrupted | unsealed_prefix | none
	TotalSteps        int    `json:"totalSteps"`
	InterruptionCount int    `json:"interruptionCount,omitempty"`
}

func synthesizeFallbackCapsuleSteps(cap *memindex.SessionCapsule) []memindex.CapsuleTrajectoryStep {
	if cap == nil {
		return nil
	}
	if len(cap.Trajectory) > 0 {
		return cap.Trajectory
	}
	var out []memindex.CapsuleTrajectoryStep
	seq := 0
	appendItems := func(items []string, kind, tool string, skipFailSuffix bool) {
		for _, raw := range items {
			t := strings.TrimSpace(raw)
			if t == "" || (skipFailSuffix && strings.HasSuffix(strings.ToLower(t), "(fail)")) {
				continue
			}
			seq++
			out = append(out, memindex.CapsuleTrajectoryStep{Step: seq, Kind: kind, Tool: tool, Target: t, Unix: cap.UpdatedUnix})
		}
	}
	appendItems(cap.ResearchSteps, "research", "research", false)
	appendItems(cap.DiscardedAttempts, "verify_fail", "shell", false)
	appendItems(cap.FilesModified, "file_edit", "edit", false)
	appendItems(cap.VerificationRuns, "verify_pass", "shell", true)
	return out
}

// appendShareTrajectoryTraces writes a session's chronological, secret-scrubbed tool trajectory
// into `exportSpace` as canonical hash-chained `core.TransitionRecord` entries.
func (a *App) appendShareTrajectoryTraces(ctx context.Context, exportSpace string, cap *memindex.SessionCapsule, cwd string) (int, error) {
	if a == nil || a.Engine == nil || cap == nil || strings.TrimSpace(exportSpace) == "" {
		return 0, nil
	}
	steps := synthesizeFallbackCapsuleSteps(cap)
	if len(steps) == 0 {
		return 0, nil
	}
	sid := strings.TrimSpace(cap.SessionID)
	if sid == "" {
		sid = "verified-session"
	}
	idemKey := "proof_traj_v1:" + strings.TrimSpace(exportSpace) + ":" + sid
	if a.DB != nil {
		if done, ok, _ := a.DB.GetKV(idemKey); ok && done == "1" {
			return 0, nil
		}
	}
	written := 0
	lastStep := 0
	for _, st := range steps {
		cleanTarget, _, _, _ := scrubAndHarvestShareMarkdown(ctx, a, exportSpace, st.Target, cwd, false)
		cleanTarget = strings.TrimSpace(cleanTarget)
		metaBytes, _ := json.Marshal(traceStepSummaryMeta{
			NektarTrajectoryV1: true,
			Step:               st.Step,
			Kind:               st.Kind,
			Tool:               strings.TrimSpace(st.Tool),
			Target:             cleanTarget,
			IOSHA256:           strings.TrimSpace(st.IOSHA256),
		})
		if _, err := a.Engine.AppendTrace(ctx, memengine.AppendTraceInput{
			Space:       exportSpace,
			SessionID:   sid,
			Client:      "proof-trajectory",
			EventKind:   core.TraceEventPostTool,
			ToolName:    firstNonEmptyShareStr(st.Tool, st.Kind),
			InputBytes:  []byte(cleanTarget),
			OutputBytes: []byte(st.IOSHA256),
			Summary:     string(metaBytes),
			Public:      true,
			Level:       0,
		}); err != nil {
			return written, err
		}
		written++
		lastStep = st.Step
	}
	if written > 0 {
		termState := "closed"
		if cap.InterruptionCount > 0 {
			termState = "interrupted"
		}
		endBytes, _ := json.Marshal(traceSessionEndMeta{
			NektarTrajectoryEndV1: true,
			TotalSteps:            written,
			LastStepSeq:           lastStep,
			TerminalState:         termState,
			InterruptionCount:     cap.InterruptionCount,
		})
		if _, err := a.Engine.AppendTrace(ctx, memengine.AppendTraceInput{
			Space:       exportSpace,
			SessionID:   sid,
			Client:      "proof-trajectory",
			EventKind:   core.TraceEventSessionEnd,
			ToolName:    "session_end",
			InputBytes:  []byte(fmt.Sprintf("session:%s:steps:%d", sid, written)),
			OutputBytes: endBytes,
			Summary:     string(endBytes),
			Public:      true,
			Level:       0,
		}); err != nil {
			return written, err
		}
		written++
		if a.DB != nil {
			_ = a.DB.SetKV(idemKey, "1")
		}
	}
	return written, nil
}

func firstNonEmptyShareStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	if strings.TrimSpace(b) != "" {
		return strings.TrimSpace(b)
	}
	return "tool"
}

type parsedTrajectoryZip struct {
	steps       []traceStepSummaryMeta
	endMeta     *traceSessionEndMeta
	endTraceIdx int
	transitions []core.CanonicalTransition
	notesMD     string
}

func parseTrajectoryZipFile(f *zip.File) parsedTrajectoryZip {
	out := parsedTrajectoryZip{endTraceIdx: -1}
	if f.UncompressedSize64 > 4<<20 {
		return out
	}
	nameLow := strings.ToLower(f.Name)
	isTrace := strings.HasPrefix(nameLow, "traces/") && strings.HasSuffix(nameLow, ".jsonl")
	isNote := strings.HasPrefix(nameLow, "notes/") && strings.HasSuffix(nameLow, ".md")
	if !isTrace && !isNote {
		return out
	}
	rc, err := f.Open()
	if err != nil {
		return out
	}
	defer func() { _ = rc.Close() }()

	if isNote {
		raw, _ := io.ReadAll(io.LimitReader(rc, 2<<20))
		out.notesMD = string(raw)
		return out
	}
	sc := bufio.NewScanner(io.LimitReader(rc, 4<<20))
	for sc.Scan() {
		var ct core.CanonicalTransition
		if json.Unmarshal(sc.Bytes(), &ct) == nil && ct.Version == 1 && ct.Class == core.RecordClassTrace {
			out.transitions = append(out.transitions, ct)
		}
		var row struct {
			Summary string `json:"summary"`
		}
		if json.Unmarshal(sc.Bytes(), &row) != nil || strings.TrimSpace(row.Summary) == "" {
			continue
		}
		var m traceStepSummaryMeta
		if json.Unmarshal([]byte(row.Summary), &m) == nil && m.NektarTrajectoryV1 {
			out.steps = append(out.steps, m)
			continue
		}
		var em traceSessionEndMeta
		if json.Unmarshal([]byte(row.Summary), &em) == nil && em.NektarTrajectoryEndV1 {
			cp := em
			out.endMeta = &cp
			out.endTraceIdx = len(out.transitions) - 1
		}
	}
	return out
}

func extractTrajectoryAndNotesFromZip(zipBytes []byte) (parsedTrajectoryZip, error) {
	if len(zipBytes) == 0 {
		return parsedTrajectoryZip{}, fmt.Errorf("empty proof archive")
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return parsedTrajectoryZip{}, fmt.Errorf("open proof archive zip: %w", err)
	}
	out := parsedTrajectoryZip{endTraceIdx: -1}
	var mdBodies []string
	for _, f := range zr.File {
		part := parseTrajectoryZipFile(f)
		baseOffset := len(out.transitions)
		out.steps = append(out.steps, part.steps...)
		out.transitions = append(out.transitions, part.transitions...)
		if part.endMeta != nil {
			out.endMeta = part.endMeta
			if part.endTraceIdx >= 0 {
				out.endTraceIdx = baseOffset + part.endTraceIdx
			}
		}
		if part.notesMD != "" {
			mdBodies = append(mdBodies, part.notesMD)
		}
	}
	out.notesMD = strings.Join(mdBodies, "\n")
	return out, nil
}

type validatedTrajectorySummary struct {
	editedSet    map[string]int
	lastEditStep int
	lastPassStep int
}

func validateMonotonicTrajectorySteps(steps []traceStepSummaryMeta) (validatedTrajectorySummary, error) {
	out := validatedTrajectorySummary{editedSet: make(map[string]int)}
	prevStep := 0
	for _, s := range steps {
		if s.Step <= prevStep {
			return out, fmt.Errorf("trajectory faithfulness failed: non-monotonic step sequence (%d after %d)", s.Step, prevStep)
		}
		prevStep = s.Step
		switch s.Kind {
		case "file_edit":
			out.lastEditStep = s.Step
			if t := strings.ToLower(strings.TrimSpace(s.Target)); t != "" {
				out.editedSet[t] = s.Step
			}
		case "verify_pass":
			out.lastPassStep = s.Step
		}
	}
	return out, nil
}

func markdownClaimsPassingVerification(fullMD string) bool {
	if strings.Contains(fullMD, "Practically Verified (Tests Passed)") {
		return true
	}
	for _, cv := range extractBacktickListOnPrefix(fullMD, "- **Verification:**") {
		if strings.HasSuffix(strings.ToLower(strings.TrimSpace(cv)), "(pass)") {
			return true
		}
	}
	return false
}

// VerifyProofArchiveFaithfulness verifies that a signed Proof Card `.zip` archive carrying
// `nektarTrajectoryV1` traces (`traces/*.jsonl`) is chronologically faithful and complete.
func VerifyProofArchiveFaithfulness(zipBytes []byte, rep *archive.ArchiveVerifyReport) error {
	_, err := VerifyProofArchiveFaithfulnessDetailed(zipBytes, rep, false)
	return err
}

func validateTrajectorySessionEnd(parsed parsedTrajectoryZip, requireSealed bool) (TrajectoryCompletenessReport, error) {
	comp := TrajectoryCompletenessReport{
		Completeness: "unsealed_prefix",
		TotalSteps:   len(parsed.steps),
	}
	if parsed.endMeta == nil {
		if requireSealed {
			return comp, fmt.Errorf("trajectory faithfulness failed: unsealed trajectory prefix missing signed session_end terminal trace")
		}
		return comp, nil
	}
	if parsed.endTraceIdx >= 0 && parsed.endTraceIdx != len(parsed.transitions)-1 {
		return TrajectoryCompletenessReport{}, fmt.Errorf("trajectory faithfulness failed: session_end marker is not the terminal trace (truncated or trailing steps)")
	}
	lastStep := parsed.steps[len(parsed.steps)-1].Step
	if parsed.endMeta.TotalSteps != len(parsed.steps) || parsed.endMeta.LastStepSeq != lastStep {
		return TrajectoryCompletenessReport{}, fmt.Errorf("trajectory faithfulness failed: truncated trajectory (got %d step(s) ending at #%d, session_end declares %d ending at #%d)", len(parsed.steps), lastStep, parsed.endMeta.TotalSteps, parsed.endMeta.LastStepSeq)
	}
	comp.InterruptionCount = parsed.endMeta.InterruptionCount
	if parsed.endMeta.TerminalState == "interrupted" || parsed.endMeta.InterruptionCount > 0 {
		comp.Completeness = "sealed_interrupted"
	} else {
		comp.Completeness = "sealed_complete"
	}
	return comp, nil
}

func verifyTrajectoryMarkdownClaims(fullMD string, val validatedTrajectorySummary) error {
	for _, cf := range extractBacktickListOnPrefix(fullMD, "- **Files Updated:**") {
		key := strings.ToLower(strings.TrimSpace(cf))
		if key != "" && val.editedSet[key] == 0 {
			return fmt.Errorf("trajectory faithfulness failed: Markdown claims file edit %q not present in signed tool trajectory", cf)
		}
	}
	if !markdownClaimsPassingVerification(fullMD) {
		return nil
	}
	if val.lastPassStep == 0 {
		return fmt.Errorf("trajectory faithfulness failed: card claims passing verification without any signed verify_pass step")
	}
	if val.lastEditStep > 0 && val.lastPassStep <= val.lastEditStep {
		return fmt.Errorf("trajectory faithfulness failed: file edited at step %d after last verify_pass at step %d", val.lastEditStep, val.lastPassStep)
	}
	return nil
}

// VerifyProofArchiveFaithfulnessDetailed verifies chronological faithfulness, unbroken
// CanonicalTransition hash-chain continuity, and signed `session_end` completeness.
func VerifyProofArchiveFaithfulnessDetailed(zipBytes []byte, rep *archive.ArchiveVerifyReport, requireSealed bool) (TrajectoryCompletenessReport, error) {
	parsed, err := extractTrajectoryAndNotesFromZip(zipBytes)
	if err != nil {
		return TrajectoryCompletenessReport{}, err
	}
	if len(parsed.steps) == 0 {
		if requireSealed {
			return TrajectoryCompletenessReport{Completeness: "none"}, fmt.Errorf("trajectory faithfulness failed: strict mode requires sealed session_end trajectory")
		}
		return TrajectoryCompletenessReport{Completeness: "none"}, nil // Legacy v1.0 Proof Cards without trajectory traces remain backward-compatible.
	}
	expectedTraces := len(parsed.steps)
	if parsed.endMeta != nil {
		expectedTraces++
	}
	if rep != nil && rep.TracesVerified < expectedTraces {
		return TrajectoryCompletenessReport{}, fmt.Errorf("trajectory faithfulness failed: archive verified %d trace(s), expected >= %d signed trajectory step(s)", rep.TracesVerified, expectedTraces)
	}
	if len(parsed.transitions) > 0 {
		if _, cErr := core.VerifyCanonicalTransitionChain(parsed.transitions, false); cErr != nil {
			return TrajectoryCompletenessReport{}, fmt.Errorf("trajectory faithfulness failed: truncated or broken trace chain: %w", cErr)
		}
	}
	val, err := validateMonotonicTrajectorySteps(parsed.steps)
	if err != nil {
		return TrajectoryCompletenessReport{}, err
	}
	comp, err := validateTrajectorySessionEnd(parsed, requireSealed)
	if err != nil {
		return comp, err
	}
	if err := verifyTrajectoryMarkdownClaims(parsed.notesMD, val); err != nil {
		return TrajectoryCompletenessReport{}, err
	}
	return comp, nil
}

func extractBacktickListOnPrefix(md, linePrefix string) []string {
	var out []string
	for line := range strings.SplitSeq(strings.ReplaceAll(md, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, linePrefix) {
			continue
		}
		out = append(out, parseBacktickSpans(strings.TrimPrefix(trimmed, linePrefix))...)
	}
	return out
}

func parseBacktickSpans(rest string) []string {
	var out []string
	for {
		start := strings.IndexByte(rest, '`')
		if start < 0 {
			break
		}
		rest = rest[start+1:]
		end := strings.IndexByte(rest, '`')
		if end < 0 {
			break
		}
		if item := strings.TrimSpace(rest[:end]); item != "" {
			out = append(out, item)
		}
		rest = rest[end+1:]
	}
	return out
}

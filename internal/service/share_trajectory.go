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
	}
	if written > 0 && a.DB != nil {
		_ = a.DB.SetKV(idemKey, "1")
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

func parseTrajectoryZipFile(f *zip.File) ([]traceStepSummaryMeta, string) {
	if f.UncompressedSize64 > 4<<20 {
		return nil, ""
	}
	nameLow := strings.ToLower(f.Name)
	isTrace := strings.HasPrefix(nameLow, "traces/") && strings.HasSuffix(nameLow, ".jsonl")
	isNote := strings.HasPrefix(nameLow, "notes/") && strings.HasSuffix(nameLow, ".md")
	if !isTrace && !isNote {
		return nil, ""
	}
	rc, err := f.Open()
	if err != nil {
		return nil, ""
	}
	defer func() { _ = rc.Close() }()

	if isNote {
		raw, _ := io.ReadAll(io.LimitReader(rc, 2<<20))
		return nil, string(raw)
	}
	var steps []traceStepSummaryMeta
	sc := bufio.NewScanner(io.LimitReader(rc, 4<<20))
	for sc.Scan() {
		var row struct {
			Summary string `json:"summary"`
		}
		if json.Unmarshal(sc.Bytes(), &row) != nil || strings.TrimSpace(row.Summary) == "" {
			continue
		}
		var m traceStepSummaryMeta
		if json.Unmarshal([]byte(row.Summary), &m) == nil && m.NektarTrajectoryV1 {
			steps = append(steps, m)
		}
	}
	return steps, ""
}

func extractTrajectoryAndNotesFromZip(zipBytes []byte) ([]traceStepSummaryMeta, string, error) {
	if len(zipBytes) == 0 {
		return nil, "", fmt.Errorf("empty proof archive")
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, "", fmt.Errorf("open proof archive zip: %w", err)
	}
	var steps []traceStepSummaryMeta
	var mdBodies []string
	for _, f := range zr.File {
		st, note := parseTrajectoryZipFile(f)
		steps = append(steps, st...)
		if note != "" {
			mdBodies = append(mdBodies, note)
		}
	}
	return steps, strings.Join(mdBodies, "\n"), nil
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
// `nektarTrajectoryV1` traces (`traces/*.jsonl`) is chronologically faithful to its Markdown claims.
func VerifyProofArchiveFaithfulness(zipBytes []byte, rep *archive.ArchiveVerifyReport) error {
	steps, fullMD, err := extractTrajectoryAndNotesFromZip(zipBytes)
	if err != nil {
		return err
	}
	if len(steps) == 0 {
		return nil // Legacy v1.0 Proof Cards without trajectory traces remain backward-compatible.
	}
	if rep != nil && rep.TracesVerified < len(steps) {
		return fmt.Errorf("trajectory faithfulness failed: archive verified %d trace(s), expected >= %d signed trajectory step(s)", rep.TracesVerified, len(steps))
	}

	val, err := validateMonotonicTrajectorySteps(steps)
	if err != nil {
		return err
	}
	for _, cf := range extractBacktickListOnPrefix(fullMD, "- **Files Updated:**") {
		key := strings.ToLower(strings.TrimSpace(cf))
		if key != "" && val.editedSet[key] == 0 {
			return fmt.Errorf("trajectory faithfulness failed: Markdown claims file edit %q not present in signed tool trajectory", cf)
		}
	}
	if markdownClaimsPassingVerification(fullMD) {
		if val.lastPassStep == 0 {
			return fmt.Errorf("trajectory faithfulness failed: card claims passing verification without any signed verify_pass step")
		}
		if val.lastEditStep > 0 && val.lastPassStep <= val.lastEditStep {
			return fmt.Errorf("trajectory faithfulness failed: file edited at step %d after last verify_pass at step %d", val.lastEditStep, val.lastPassStep)
		}
	}
	return nil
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

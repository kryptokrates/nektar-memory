package extract

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

const (
	// StepVerifyNoOp marks a test command that exited 0 without executing any actual tests
	// (e.g. Go `[no test files]` / `no tests to run`, Pytest `collected 0 items`, Cargo `running 0 tests`).
	StepVerifyNoOp WorkStepKind = "verify_noop"
	// StepGateDenied marks a tool attempt blocked pre-execution by Nektar's safety or secret-exfil gate.
	StepGateDenied WorkStepKind = "gate_denied"

	// MaxTrajectorySteps bounds the persisted per-session chronological step ring.
	MaxTrajectorySteps = 32
)

// TrajectoryStep records one chronological, secret-scrubbed, path-sanitized tool execution step.
type TrajectoryStep struct {
	Step     int          `json:"step"`
	Kind     WorkStepKind `json:"kind"`
	Tool     string       `json:"tool,omitempty"`
	Target   string       `json:"target,omitempty"`
	IOSHA256 string       `json:"ioSha256,omitempty"`
	Unix     int64        `json:"ts,omitempty"`
}

var (
	reGoRealPkgOK      = regexp.MustCompile(`(?m)^ok\s+\S+`)
	reGoNoTestsMarker  = regexp.MustCompile(`(?i)(\[no test files\]|\[no tests to run\]|testing:\s+warning:\s+no tests to run)`)
	rePytestZeroItems  = regexp.MustCompile(`(?i)(\bcollected\s+0\s+items\b|\bno tests ran\b)`)
	reJSNoTestsFound   = regexp.MustCompile(`(?i)(\bno tests found\b|\b0 test suites\b)`)
	reMochaZeroPassing = regexp.MustCompile(`(?i)\b0\s+passing\b`)
	reMochaNonZeroPass = regexp.MustCompile(`(?i)\b[1-9]\d*\s+passing\b`)
	reCargoZeroTests   = regexp.MustCompile(`(?i)\brunning\s+0\s+tests\b`)
	reCargoNonZeroTest = regexp.MustCompile(`(?i)\brunning\s+[1-9]\d*\s+tests?\b`)
)

// ComputeStepIOSHA256 returns a compact 32-hex-char (128-bit) SHA-256 commitment over scrubbed tool I/O.
func ComputeStepIOSHA256(cleanInput, cleanOutput []byte) string {
	h := sha256.New()
	_, _ = h.Write(cleanInput)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(cleanOutput)
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

// IsNoOpVerificationOutput deterministically detects test runners that exited 0 with 0 executed tests.
// Multi-package `go test ./...` runs that include both `[no test files]` packages AND at least one real
// `ok <pkg>` package are correctly treated as real passing test runs (zero false positives).
func IsNoOpVerificationOutput(cmd, decodedOutput string) bool {
	out := strings.TrimSpace(decodedOutput)
	if out == "" {
		return false
	}
	lowCmd := strings.ToLower(strings.TrimSpace(cmd))

	if strings.HasPrefix(lowCmd, "go test") || strings.Contains(lowCmd, " go test") || strings.Contains(lowCmd, ";go test") {
		if !reGoNoTestsMarker.MatchString(out) {
			return false
		}
		for line := range strings.SplitSeq(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
			trimmed := strings.TrimSpace(line)
			if reGoRealPkgOK.MatchString(trimmed) && !reGoNoTestsMarker.MatchString(trimmed) {
				return false
			}
		}
		return true
	}

	if rePytestZeroItems.MatchString(out) || reJSNoTestsFound.MatchString(out) {
		return true
	}
	if reMochaZeroPassing.MatchString(out) && !reMochaNonZeroPass.MatchString(out) {
		return true
	}
	if reCargoZeroTests.MatchString(out) && !reCargoNonZeroTest.MatchString(out) {
		return true
	}
	return false
}

// DetectTrajectoryLoops identifies repeated identical failing or denied `(kind, target)` steps (>= 3x)
// so dead-end agent loops are surfaced explicitly under DiscardedAttempts.
func DetectTrajectoryLoops(steps []TrajectoryStep) []string {
	if len(steps) < 3 {
		return nil
	}
	counts := make(map[string]int)
	order := make([]string, 0, 4)
	labels := make(map[string]string)
	for _, s := range steps {
		if s.Kind != StepVerifyFail && s.Kind != StepGateDenied {
			continue
		}
		tgt := strings.TrimSpace(s.Target)
		if tgt == "" {
			tgt = strings.TrimSpace(s.Tool)
		}
		if tgt == "" {
			continue
		}
		key := string(s.Kind) + "\x00" + strings.ToLower(tgt)
		if counts[key] == 0 {
			order = append(order, key)
			labels[key] = tgt
		}
		counts[key]++
	}
	var warnings []string
	for _, k := range order {
		if counts[k] >= 3 {
			warnings = append(warnings, fmt.Sprintf("loop: %s (failed %dx)", labels[k], counts[k]))
		}
	}
	return warnings
}

// TrajectoryPromotionInput carries both summary lists and chronological step invariants for promotion gating.
type TrajectoryPromotionInput struct {
	ResearchSteps      []string
	FilesModified      []string
	VerificationRuns   []string
	DiscardedExtra     []string
	OutcomeSummary     string
	ToolCount          int
	AlreadyPromoted    bool
	LastEditStep       int
	LastVerifyPassStep int
	NoOpVerifyCount    int
	Steps              []TrajectoryStep
}

func collectTrajectoryDiscarded(in TrajectoryPromotionInput) ([]string, bool) {
	discarded, endedInFail := ExtractDiscardedAttempts(in.VerificationRuns)
	for _, extra := range in.DiscardedExtra {
		t := strings.TrimSpace(extra)
		if t != "" && !containsCaseInsensitive(discarded, t) {
			discarded = append(discarded, t)
		}
	}
	for _, lw := range DetectTrajectoryLoops(in.Steps) {
		if !containsCaseInsensitive(discarded, lw) {
			discarded = append(discarded, lw)
		}
	}
	return discarded, endedInFail
}

func collectVerificationRunFlags(runs []string) (seenFail, seenPass bool) {
	for _, run := range runs {
		low := strings.ToLower(strings.TrimSpace(run))
		if strings.HasSuffix(low, "(fail)") {
			seenFail = true
		} else if strings.HasSuffix(low, "(pass)") {
			seenPass = true
		}
	}
	return seenFail, seenPass
}

// ShouldAutoPromoteTrajectory enforces strict chronological trajectory verification before a session
// can enter Layer-3 Verified Library memory.
func ShouldAutoPromoteTrajectory(in TrajectoryPromotionInput) AutoPromoteDecision {
	discarded, endedInFail := collectTrajectoryDiscarded(in)
	if in.AlreadyPromoted {
		return AutoPromoteDecision{
			Promote:           false,
			MemoryLayer:       LayerVerifiedLibrary,
			QualityTier:       QualityConfirmedOrReused,
			DiscardedAttempts: discarded,
		}
	}
	if endedInFail {
		return AutoPromoteDecision{
			Promote:           false,
			MemoryLayer:       LayerWorkingSummary,
			QualityTier:       QualityDiscarded,
			Reason:            "unresolved_verification_failure",
			DiscardedAttempts: discarded,
		}
	}

	seenFail, seenPass := collectVerificationRunFlags(in.VerificationRuns)
	hasEdits := len(in.FilesModified) > 0 || in.LastEditStep > 0
	if reason := unverifiedEditBlockReason(in, hasEdits, seenPass); reason != "" {
		return AutoPromoteDecision{
			Promote:           false,
			MemoryLayer:       LayerWorkingSummary,
			QualityTier:       QualityWorking,
			Reason:            reason,
			DiscardedAttempts: discarded,
		}
	}

	estSaved := max(3, max(in.ToolCount-1, len(in.ResearchSteps)+len(in.FilesModified)+len(in.VerificationRuns)))
	switch {
	case seenFail && seenPass:
		return AutoPromoteDecision{
			Promote:           true,
			MemoryLayer:       LayerVerifiedLibrary,
			QualityTier:       QualityPracticalVerified,
			Reason:            "resolved_failing_check",
			SavedStepsEst:     estSaved,
			DiscardedAttempts: discarded,
		}
	case hasEdits && seenPass:
		return AutoPromoteDecision{
			Promote:           true,
			MemoryLayer:       LayerVerifiedLibrary,
			QualityTier:       QualityPracticalVerified,
			Reason:            "verified_edit_and_test",
			SavedStepsEst:     estSaved,
			DiscardedAttempts: discarded,
		}
	case !hasEdits && len(in.ResearchSteps) >= 2 && len(strings.TrimSpace(in.OutcomeSummary)) >= 40:
		return AutoPromoteDecision{
			Promote:           true,
			MemoryLayer:       LayerVerifiedLibrary,
			QualityTier:       QualitySourceBacked,
			Reason:            "source_backed_synthesis",
			SavedStepsEst:     max(len(in.ResearchSteps), 3),
			DiscardedAttempts: discarded,
		}
	}

	layer := LayerFlightRecorder
	if len(in.ResearchSteps) > 0 || hasEdits || strings.TrimSpace(in.OutcomeSummary) != "" {
		layer = LayerWorkingSummary
	}
	return AutoPromoteDecision{
		Promote:           false,
		MemoryLayer:       layer,
		QualityTier:       QualityWorking,
		DiscardedAttempts: discarded,
	}
}

func unverifiedEditBlockReason(in TrajectoryPromotionInput, hasEdits, seenPass bool) string {
	if in.LastEditStep > 0 && in.LastVerifyPassStep > 0 && in.LastEditStep > in.LastVerifyPassStep {
		return "post_test_unverified_edit"
	}
	if hasEdits && (!seenPass || (in.LastEditStep > 0 && in.LastVerifyPassStep <= in.LastEditStep)) {
		if in.NoOpVerifyCount > 0 {
			return "noop_verification_only"
		}
		return "unverified_file_edit"
	}
	return ""
}

func containsCaseInsensitive(items []string, needle string) bool {
	for _, it := range items {
		if strings.EqualFold(strings.TrimSpace(it), strings.TrimSpace(needle)) {
			return true
		}
	}
	return false
}

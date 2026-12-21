package extract

import (
	"strings"
	"testing"
)

func TestTrajectoryVerify_BlocksPostTestUnverifiedEditAndEmptyTests(t *testing.T) {
	// 1. Go single-package `[no test files]` and `no tests to run` MUST classify as StepVerifyNoOp (never verify_pass).
	sNoFiles := ClassifyToolStep("/repo", "Bash", []byte(`{"command":"go test ./cmd/foo"}`), []byte("?   \tgithub.com/acme/repo/cmd/foo\t[no test files]"), false)
	if sNoFiles.Kind != StepVerifyNoOp {
		t.Fatalf("expected StepVerifyNoOp for [no test files], got %+v", sNoFiles)
	}
	sNoTestsRun := ClassifyToolStep("/repo", "Bash", []byte(`{"command":"go test -run NonExistent ./..."}`), []byte("testing: warning: no tests to run\nPASS\nok  \tgithub.com/acme/repo\t0.002s [no tests to run]"), false)
	if sNoTestsRun.Kind != StepVerifyNoOp {
		t.Fatalf("expected StepVerifyNoOp for warning: no tests to run, got %+v", sNoTestsRun)
	}

	// 2. Multi-package `go test ./...` with BOTH `[no test files]` AND real `ok` package MUST classify as StepVerifyPass!
	sMixedGo := ClassifyToolStep("/repo", "Bash", []byte(`{"command":"go test ./..."}`), []byte("?   \tgithub.com/acme/repo/cmd/foo\t[no test files]\nok  \tgithub.com/acme/repo/internal/auth\t0.042s"), false)
	if sMixedGo.Kind != StepVerifyPass {
		t.Fatalf("expected StepVerifyPass for multi-package go test with real ok package, got %+v", sMixedGo)
	}

	// 3. Pytest `collected 0 items` and Cargo `running 0 tests` MUST classify as StepVerifyNoOp.
	sPyNoOp := ClassifyToolStep("/repo", "Bash", []byte(`{"command":"pytest tests/"}`), []byte("collected 0 items\n\n=== no tests ran in 0.01s ==="), false)
	if sPyNoOp.Kind != StepVerifyNoOp {
		t.Fatalf("expected StepVerifyNoOp for pytest 0 items, got %+v", sPyNoOp)
	}
	sCargoNoOp := ClassifyToolStep("/repo", "Bash", []byte(`{"command":"cargo test"}`), []byte("running 0 tests\n\ntest result: ok. 0 passed; 0 failed"), false)
	if sCargoNoOp.Kind != StepVerifyNoOp {
		t.Fatalf("expected StepVerifyNoOp for cargo 0 tests, got %+v", sCargoNoOp)
	}

	// 4. Chronological Edit-After-Test Bug: `go test (pass)` at step 2 -> `edit_file` at step 3 without re-testing MUST NOT promote!
	decPostEdit := ShouldAutoPromoteTrajectory(TrajectoryPromotionInput{
		ResearchSteps:      []string{"internal/auth/jwt.go"},
		FilesModified:      []string{"internal/auth/jwt.go"},
		VerificationRuns:   []string{"go test ./internal/auth/... (pass)"},
		OutcomeSummary:     "Edited jwt.go after running tests without re-running tests.",
		ToolCount:          4,
		LastEditStep:       3,
		LastVerifyPassStep: 2,
	})
	if decPostEdit.Promote || decPostEdit.Reason != "post_test_unverified_edit" || decPostEdit.QualityTier != QualityWorking {
		t.Fatalf("expected post-test unverified edit to block promotion, got %+v", decPostEdit)
	}

	// 5. Untested file edit with >= 2 research sources MUST NOT fall through to `source_backed`!
	decFallthrough := ShouldAutoPromoteTrajectory(TrajectoryPromotionInput{
		ResearchSteps:   []string{"internal/a.go", "internal/b.go", "docs/spec.md"},
		FilesModified:   []string{"internal/a.go"},
		OutcomeSummary:  "Refactored internal/a.go based on 3 sources without running any verification tests.",
		ToolCount:       5,
		LastEditStep:    4,
		NoOpVerifyCount: 1,
	})
	if decFallthrough.Promote || decFallthrough.Reason != "noop_verification_only" {
		t.Fatalf("expected untested edit with no-op test NOT to fall through to source_backed, got %+v", decFallthrough)
	}

	// 6. Valid chronological order (`edit` at step 2 -> `verify_pass` at step 4) + 3x failure loop warning MUST promote cleanly with loop warning preserved!
	steps := []TrajectoryStep{
		{Step: 1, Kind: StepVerifyFail, Tool: "Bash", Target: "go test ./internal/auth/..."},
		{Step: 2, Kind: StepVerifyFail, Tool: "Bash", Target: "go test ./internal/auth/..."},
		{Step: 3, Kind: StepVerifyFail, Tool: "Bash", Target: "go test ./internal/auth/..."},
		{Step: 4, Kind: StepFileEdit, Tool: "Edit", Target: "internal/auth/jwt.go"},
		{Step: 5, Kind: StepVerifyPass, Tool: "Bash", Target: "go test ./internal/auth/..."},
	}
	decValid := ShouldAutoPromoteTrajectory(TrajectoryPromotionInput{
		ResearchSteps:      []string{"internal/auth/jwt.go"},
		FilesModified:      []string{"internal/auth/jwt.go"},
		VerificationRuns:   []string{"go test ./internal/auth/... (fail)", "go test ./internal/auth/... (pass)"},
		OutcomeSummary:     "Fixed JWT clock skew after 3 failed test iterations.",
		ToolCount:          5,
		LastEditStep:       4,
		LastVerifyPassStep: 5,
		Steps:              steps,
	})
	if !decValid.Promote || decValid.QualityTier != QualityPracticalVerified {
		t.Fatalf("expected valid Edit < VerifyPass trajectory to promote as practical_verified, got %+v", decValid)
	}
	foundLoop := false
	for _, d := range decValid.DiscardedAttempts {
		if strings.HasPrefix(d, "loop: go test ./internal/auth/...") {
			foundLoop = true
		}
	}
	if !foundLoop {
		t.Fatalf("expected 3x failure loop warning in DiscardedAttempts, got %+v", decValid.DiscardedAttempts)
	}
}

func TestClassifyToolStepCodexApplyPatch(t *testing.T) {
	cwd := `C:\Users\alice\repo`
	in := []byte(`{"command":"*** Begin Patch\n*** Update File: C:\\Users\\alice\\repo\\calc.go\n@@\n-return a + b\n+return a * b\n*** End Patch"}`)
	got := ClassifyToolStep(cwd, "apply_patch", in, []byte(`{"ok":true}`), false)
	if got.Kind != StepFileEdit {
		t.Fatalf("expected Codex apply_patch to classify as %q, got %q (label=%q rel=%q)", StepFileEdit, got.Kind, got.Label, got.RelFile)
	}
	if got.RelFile != "calc.go" {
		t.Fatalf("expected RelFile=calc.go, got %q", got.RelFile)
	}
}

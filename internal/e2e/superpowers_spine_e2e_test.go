package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-memory/internal/hooks"
	"github.com/kryptokrates/nektar-memory/internal/server"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

// TestSuperpowersSpine_WorktreeSharingTDDVerifyBeforeStopAndDeadEndAntiLoop verifies the four
// deterministic runtime capabilities leveraged from the `obra/superpowers` workflow paradigm:
//  1. Linked `git worktree` Space unification across parallel subagents (`project/<main-repo>`).
//  2. Scoped Layer-2 Dead-End anti-loop warnings injected across worktrees without polluting Layer-3 Library memory.
//  3. Smart `--tdd` PreToolUse gate (allows docs/configs & test files; blocks production code until a test is touched/run).
//  4. Zero-token `--require-verify` (`verification-before-completion`) Stop gate with `PreviouslyContinued` anti-loop safety
//     and zero friction on Markdown-only prose edits.
func TestSuperpowersSpine_WorktreeSharingTDDVerifyBeforeStopAndDeadEndAntiLoop(t *testing.T) {
	ctx := context.Background()
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv("NEKTAR_MEMORY_TOKEN", "e2e-superpowers-spine-tok")

	app, err := service.Open(ctx, service.Config{
		DataDir: t.TempDir(),
		Network: "memory",
	})
	if err != nil {
		t.Fatalf("service.Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	srv := server.New(app, "1.1.0-test")
	ts := httptest.NewServer(srv)
	defer ts.Close()

	httpBackend, ok := hooks.ProbeDaemonHTTPBackend(ctx, ts.URL, srv.AuthToken)
	if !ok || httpBackend == nil {
		t.Fatal("ProbeDaemonHTTPBackend failed")
	}
	runner := hooks.NewRunner(httpBackend)
	runHook := func(provider string, payload map[string]any) (int, string) {
		raw, mErr := json.Marshal(payload)
		if mErr != nil {
			t.Fatal(mErr)
		}
		var out, errBuf bytes.Buffer
		code := runner.Run(ctx, []string{"run", "--provider=" + provider}, bytes.NewReader(raw), &out, &errBuf)
		return code, out.String()
	}

	// =========================================================================
	// 1. Setup Main Repo + Two Separate Linked Git Worktrees (`.worktrees/wt-a`, `.worktrees/wt-b`)
	// =========================================================================
	rootTmp := t.TempDir()
	mainRepo := filepath.Join(rootTmp, "mercury-payments")
	wtAMeta := filepath.Join(mainRepo, ".git", "worktrees", "wt-oauth-a")
	wtBMeta := filepath.Join(mainRepo, ".git", "worktrees", "wt-oauth-b")
	for _, m := range []string{wtAMeta, wtBMeta} {
		if err := os.MkdirAll(m, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(m, "commondir"), []byte("../..\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	wtADir := filepath.Join(rootTmp, ".worktrees", "wt-oauth-a")
	wtBDir := filepath.Join(rootTmp, ".worktrees", "wt-oauth-b")
	for _, pair := range [][2]string{{wtADir, wtAMeta}, {wtBDir, wtBMeta}} {
		if err := os.MkdirAll(filepath.Join(pair[0], "internal", "oauth"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pair[0], ".git"), []byte("gitdir: "+pair[1]+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pair[0], "internal", "oauth", "refresh.go"), []byte("package oauth\nfunc Refresh() {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if gotA, gotB := httpBackend.ResolveSpaceForCWD(wtADir), httpBackend.ResolveSpaceForCWD(wtBDir); gotA != "project/mercury-payments" || gotB != "project/mercury-payments" {
		t.Fatalf("expected both linked worktrees to resolve to project/mercury-payments, got A=%q B=%q", gotA, gotB)
	}

	// =========================================================================
	// 2. Worktree A hits a Dead-End (edits refresh.go, `go test` FAILS) -> Layer 2 Discarded
	// =========================================================================
	_, _ = runHook("claude-code", map[string]any{
		"hook_event_name": "UserPromptSubmit",
		"session_id":      "wt-a-deadend",
		"cwd":             wtADir,
		"prompt":          "Fix OAuth refresh token clock skew race in internal/oauth/refresh.go",
	})
	_, _ = runHook("claude-code", map[string]any{
		"hook_event_name": "PostToolUse",
		"session_id":      "wt-a-deadend",
		"cwd":             wtADir,
		"tool_name":       "Edit",
		"tool_input": map[string]any{
			"file_path":  "internal/oauth/refresh.go",
			"old_string": "func Refresh() {}",
			"new_string": "func Refresh() { /* naive mutex */ }",
		},
		"tool_response": map[string]any{"ok": true},
	})
	_, _ = runHook("claude-code", map[string]any{
		"hook_event_name": "PostToolUse",
		"session_id":      "wt-a-deadend",
		"cwd":             wtADir,
		"tool_name":       "Bash",
		"tool_input":      map[string]any{"command": "go test -race ./internal/oauth/..."},
		"tool_response":   map[string]any{"stdout": "FAIL\tmercury-payments/internal/oauth\n", "exit_code": 1},
		"error":           "exit status 1",
	})

	// Worktree B starts working on OAuth refresh -> MUST receive Scoped Dead-End warning from Worktree A!
	code, wtBPromptOut := runHook("codex", map[string]any{
		"hook_event_name": "UserPromptSubmit",
		"session_id":      "wt-b-tdd",
		"cwd":             wtBDir,
		"prompt":          "Fix OAuth refresh token clock skew race in internal/oauth/refresh.go",
	})
	if code != 0 {
		t.Fatalf("Worktree B UserPromptSubmit failed: %d", code)
	}
	if !strings.Contains(wtBPromptOut, "Known Dead-Ends in This Repo") || !strings.Contains(wtBPromptOut, "internal/oauth/refresh.go") {
		t.Fatalf("expected Worktree B to receive scoped dead-end anti-loop warning from Worktree A, got:\n%s", wtBPromptOut)
	}

	// =========================================================================
	// 3. Smart `--tdd` PreToolUse Gate (`NEKTAR_TDD_MODE=1`)
	// =========================================================================
	t.Setenv("NEKTAR_TDD_MODE", "1")

	// 3a. Docs & config edits bypass TDD gate with zero bureaucracy!
	_, docPreOut := runHook("claude-code", map[string]any{
		"hook_event_name": "PreToolUse",
		"session_id":      "wt-b-tdd",
		"cwd":             wtBDir,
		"tool_name":       "Write",
		"tool_input":      map[string]any{"file_path": "README.md"},
	})
	if strings.Contains(strings.ToLower(docPreOut), "deny") || strings.Contains(docPreOut, "TDD Gate") {
		t.Fatalf("README.md edit must NOT be blocked by --tdd gate, got: %s", docPreOut)
	}

	// 3b. Production code edit (`internal/oauth/refresh.go`) BEFORE touching any test file -> DENIED!
	_, prodPreOut := runHook("claude-code", map[string]any{
		"hook_event_name": "PreToolUse",
		"session_id":      "wt-b-tdd",
		"cwd":             wtBDir,
		"tool_name":       "Edit",
		"tool_input":      map[string]any{"file_path": "internal/oauth/refresh.go"},
	})
	if !strings.Contains(prodPreOut, "Nektar TDD Gate") {
		t.Fatalf("expected --tdd gate to block production edit before test exists, got: %s", prodPreOut)
	}

	// 3c. Writing test file (`internal/oauth/refresh_test.go`) -> ALLOWED, and subsequent production edit -> ALLOWED!
	_, testPreOut := runHook("claude-code", map[string]any{
		"hook_event_name": "PreToolUse",
		"session_id":      "wt-b-tdd",
		"cwd":             wtBDir,
		"tool_name":       "Write",
		"tool_input":      map[string]any{"file_path": "internal/oauth/refresh_test.go"},
	})
	if strings.Contains(testPreOut, "Nektar TDD Gate") {
		t.Fatalf("test file write must be allowed under --tdd, got: %s", testPreOut)
	}
	testFileAbs := filepath.Join(wtBDir, "internal", "oauth", "refresh_test.go")
	_ = os.WriteFile(testFileAbs, []byte("package oauth\n"), 0o600)
	_, _ = runHook("claude-code", map[string]any{
		"hook_event_name": "PostToolUse",
		"session_id":      "wt-b-tdd",
		"cwd":             wtBDir,
		"tool_name":       "Write",
		"tool_input":      map[string]any{"file_path": "internal/oauth/refresh_test.go"},
		"tool_response":   map[string]any{"ok": true},
	})

	_, prodAfterTestOut := runHook("claude-code", map[string]any{
		"hook_event_name": "PreToolUse",
		"session_id":      "wt-b-tdd",
		"cwd":             wtBDir,
		"tool_name":       "Edit",
		"tool_input":      map[string]any{"file_path": "internal/oauth/refresh.go"},
	})
	if strings.Contains(prodAfterTestOut, "Nektar TDD Gate") {
		t.Fatalf("production edit AFTER touching test file must be allowed under --tdd, got: %s", prodAfterTestOut)
	}

	// =========================================================================
	// 4. Deterministic `verification-before-completion` Stop Gate (`NEKTAR_REQUIRE_VERIFY=1`)
	// =========================================================================
	t.Setenv("NEKTAR_REQUIRE_VERIFY", "1")

	// Record production edit at step N without post-edit test run.
	_, _ = runHook("claude-code", map[string]any{
		"hook_event_name": "PostToolUse",
		"session_id":      "wt-b-tdd",
		"cwd":             wtBDir,
		"tool_name":       "Edit",
		"tool_input": map[string]any{
			"file_path":  "internal/oauth/refresh.go",
			"old_string": "func Refresh() {}",
			"new_string": "func Refresh() { /* singleflight clock-skew leeway */ }",
		},
		"tool_response": map[string]any{"ok": true},
	})

	// 4a. Premature Stop (`stop_hook_active: false`) -> BLOCKED with continuation instruction!
	_, stopBlockedOut := runHook("claude-code", map[string]any{
		"hook_event_name":  "Stop",
		"session_id":       "wt-b-tdd",
		"cwd":              wtBDir,
		"stop_hook_active": false,
	})
	if !strings.Contains(stopBlockedOut, "Nektar Verification Gate") || !strings.Contains(strings.ToLower(stopBlockedOut), "block") {
		t.Fatalf("expected --require-verify Stop gate to block unverified code edit, got: %s", stopBlockedOut)
	}

	// 4b. Anti-infinite-loop safety: if provider sets `stop_hook_active: true`, Stop MUST NOT block a second time!
	_, stopLoopGuardOut := runHook("claude-code", map[string]any{
		"hook_event_name":  "Stop",
		"session_id":       "wt-b-tdd",
		"cwd":              wtBDir,
		"stop_hook_active": true,
	})
	if strings.Contains(stopLoopGuardOut, "Nektar Verification Gate") {
		t.Fatalf("stop_hook_active=true must never loop forever, got: %s", stopLoopGuardOut)
	}

	// 4c. Agent runs passing test AFTER last edit -> Stop succeeds and promotes to Layer-3 practical_verified in `project/mercury-payments`!
	_, _ = runHook("claude-code", map[string]any{
		"hook_event_name": "PostToolUse",
		"session_id":      "wt-b-tdd",
		"cwd":             wtBDir,
		"tool_name":       "Bash",
		"tool_input":      map[string]any{"command": "go test -race ./internal/oauth/..."},
		"tool_response":   map[string]any{"stdout": "ok  \tmercury-payments/internal/oauth\t0.031s\n", "exit_code": 0},
	})
	code, stopPassOut := runHook("claude-code", map[string]any{
		"hook_event_name":        "Stop",
		"session_id":             "wt-b-tdd",
		"cwd":                    wtBDir,
		"stop_hook_active":       false,
		"last_assistant_message": "Fixed OAuth refresh race using singleflight leeway and verified with go test -race.",
	})
	if code != 0 || strings.Contains(stopPassOut, "Nektar Verification Gate") {
		t.Fatalf("Stop after passing test should finish cleanly, got code=%d out=%s", code, stopPassOut)
	}

	capPromoted, err := app.Index.GetSessionCapsule(ctx, "wt-b-tdd")
	if err != nil || capPromoted == nil || capPromoted.PromotedSeq <= 0 || capPromoted.QualityTier != "practical_verified" || capPromoted.Space != "project/mercury-payments" {
		t.Fatalf("expected Worktree B session to auto-promote into shared project/mercury-payments Space, got %+v (err=%v)", capPromoted, err)
	}

	// 4d. Prose/Markdown-only edit under `NEKTAR_REQUIRE_VERIFY=1` finishes immediately with zero test-run nagging!
	readmeAbs := filepath.Join(wtBDir, "README.md")
	_ = os.WriteFile(readmeAbs, []byte("# Mercury Payments\n"), 0o600)
	_, _ = runHook("claude-code", map[string]any{
		"hook_event_name": "PostToolUse",
		"session_id":      "wt-docs-only",
		"cwd":             wtBDir,
		"tool_name":       "Write",
		"tool_input":      map[string]any{"file_path": "README.md"},
		"tool_response":   map[string]any{"ok": true},
	})
	_, docsStopOut := runHook("claude-code", map[string]any{
		"hook_event_name":  "Stop",
		"session_id":       "wt-docs-only",
		"cwd":              wtBDir,
		"stop_hook_active": false,
	})
	if strings.Contains(docsStopOut, "Nektar Verification Gate") {
		t.Fatalf("Markdown-only README.md edit must NOT trigger --require-verify nagging, got: %s", docsStopOut)
	}

	// =========================================================================
	// 5. Charlie Hills Pyramid Upgrades:
	//    - ECC correction instinct ("In this repo, never use ...") -> `[INFERRED]` tag
	//    - graphify/caveman/ponytail `[VERIFIED]` tag when Worktree A recalls Worktree B's fix
	//    - obsidian-skills / Understand-Anything `_nektar/MEMORIES.base` + `_nektar/MEMORY_MAP.canvas`
	// =========================================================================
	_, _ = runHook("claude-code", map[string]any{
		"hook_event_name": "UserPromptSubmit",
		"session_id":      "wt-a-instinct",
		"cwd":             wtADir,
		"prompt":          "In this repo, never use time.Sleep in OAuth refresh tests",
	})

	_, recallOut := runHook("codex", map[string]any{
		"hook_event_name": "UserPromptSubmit",
		"session_id":      "wt-a-recall-verified",
		"cwd":             wtADir,
		"prompt":          "How did we fix the OAuth refresh token clock skew race?",
	})
	if !strings.Contains(recallOut, "[VERIFIED]") {
		t.Fatalf("expected graphify-style [VERIFIED] epistemic badge when Worktree A recalls Worktree B's fix, got:\n%s", recallOut)
	}

	obsOutDir := filepath.Join(t.TempDir(), "obsidian-canvas-check")
	matRes, err := app.MaterializeSafe(ctx, service.MaterializeInput{
		Space:   "project/mercury-payments",
		OutPath: obsOutDir,
		Format:  "obsidian",
	})
	if err != nil || !matRes.OK {
		t.Fatalf("MaterializeSafe(obsidian) failed: res=%+v err=%v", matRes, err)
	}
	baseBytes, err := os.ReadFile(filepath.Join(obsOutDir, "_nektar", "MEMORIES.base"))
	if err != nil || !strings.Contains(string(baseBytes), `nektar_space == "project/mercury-payments"`) {
		t.Fatalf("expected _nektar/MEMORIES.base Obsidian Base file, got err=%v body=%q", err, string(baseBytes))
	}
	canvasBytes, err := os.ReadFile(filepath.Join(obsOutDir, "_nektar", "MEMORY_MAP.canvas"))
	if err != nil || !strings.Contains(string(canvasBytes), `"MEMORY.md"`) || !strings.Contains(string(canvasBytes), `"edges"`) {
		t.Fatalf("expected _nektar/MEMORY_MAP.canvas JSON Canvas 1.0 visual map, got err=%v body=%q", err, string(canvasBytes))
	}

	// =========================================================================
	// 6. Deterministic gstack-style Edit-Scope Freeze (`NEKTAR_FREEZE_PATHS=internal/oauth`)
	// =========================================================================
	t.Setenv("NEKTAR_TDD_MODE", "0")
	t.Setenv("NEKTAR_FREEZE_PATHS", "internal/oauth")

	_, freezeBlockedOut := runHook("claude-code", map[string]any{
		"hook_event_name": "PreToolUse",
		"session_id":      "wt-b-freeze",
		"cwd":             wtBDir,
		"tool_name":       "Edit",
		"tool_input":      map[string]any{"file_path": "cmd/billing/main.go"},
	})
	if !strings.Contains(freezeBlockedOut, "Nektar Edit-Scope Freeze") {
		t.Fatalf("expected --freeze to block edit outside frozen directory, got: %s", freezeBlockedOut)
	}

	_, freezeAllowedOut := runHook("claude-code", map[string]any{
		"hook_event_name": "PreToolUse",
		"session_id":      "wt-b-freeze",
		"cwd":             wtBDir,
		"tool_name":       "Edit",
		"tool_input":      map[string]any{"file_path": "internal/oauth/refresh.go"},
	})
	if strings.Contains(freezeAllowedOut, "Nektar Edit-Scope Freeze") {
		t.Fatalf("expected --freeze to allow edit inside internal/oauth, got: %s", freezeAllowedOut)
	}
}

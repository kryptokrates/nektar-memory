package hooks

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHelperFakeGHCLI(t *testing.T) {
	if os.Getenv("NEKTAR_TEST_FAKE_GH") != "1" {
		return
	}
	stateFile := os.Getenv("NEKTAR_TEST_FAKE_GH_STATE")
	args := os.Args
	sep := -1
	for i, a := range args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 || sep+3 >= len(args) {
		os.Exit(2)
	}
	ghArgs := args[sep+1:]
	if len(ghArgs) >= 2 && ghArgs[0] == "pr" && ghArgs[1] == "view" {
		raw, _ := os.ReadFile(stateFile)
		_, _ = os.Stdout.Write(raw)
		os.Exit(0)
	}
	if len(ghArgs) >= 2 && ghArgs[0] == "pr" && ghArgs[1] == "edit" {
		body, _ := io.ReadAll(os.Stdin)
		_ = os.WriteFile(stateFile, body, 0o600)
		os.Exit(0)
	}
	os.Exit(1)
}

func TestAutoAttachGitHubPRProofOnGHPRCreateAndOptOut(t *testing.T) {
	tmp := t.TempDir()
	stateFile := filepath.Join(tmp, "pr_body.md")
	initialHumanBody := "## Human PR Summary\n\nImplements Stripe webhook deduplication.\n"
	if err := os.WriteFile(stateFile, []byte(initialHumanBody), 0o600); err != nil {
		t.Fatal(err)
	}

	// Build a tiny wrapper script/cmd invoking our own test binary as fake `gh`.
	testExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var wrapperPath string
	if strings.HasSuffix(strings.ToLower(testExe), ".exe") {
		wrapperPath = filepath.Join(tmp, "fake-gh.cmd")
		script := "@echo off\r\nset NEKTAR_TEST_FAKE_GH=1\r\nset NEKTAR_TEST_FAKE_GH_STATE=" + stateFile + "\r\n\"" + testExe + "\" -test.run=^TestHelperFakeGHCLI$ -- %*\r\n"
		if err := os.WriteFile(wrapperPath, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	} else {
		wrapperPath = filepath.Join(tmp, "fake-gh.sh")
		script := "#!/bin/sh\nNEKTAR_TEST_FAKE_GH=1 NEKTAR_TEST_FAKE_GH_STATE=\"" + stateFile + "\" \"" + testExe + "\" -test.run='^TestHelperFakeGHCLI$' -- \"$@\"\n"
		if err := os.WriteFile(wrapperPath, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	prevGH := ghBinaryOverride
	ghBinaryOverride = wrapperPath
	t.Cleanup(func() { ghBinaryOverride = prevGH })

	backend := NewInProcessBackend(newTestHookMemory(t), nil)
	sampleBlock := "<!-- nektar-verified-work:start -->\n### Verified Agent Work — Test\n<!-- nektar-verified-work:end -->"
	backend.BuildPRProof = func(_ context.Context, _, _, _ string) (string, int, error) {
		return sampleBlock, 1, nil
	}

	runner := NewRunner(backend)
	postPayload := map[string]any{
		"session_id":      "sess-gh-pr-1",
		"cwd":             tmp,
		"hook_event_name": "PostToolUse",
		"tool_name":       "Bash",
		"tool_input": map[string]any{
			"command": `gh pr create --title "Fix webhook dedup" --body "Implements Stripe webhook deduplication."`,
		},
		"tool_response": "https://github.com/acme/payments/pull/42\n",
	}

	code1, out1 := runHookPayload(t, runner, "claude-code", postPayload)
	if code1 != 0 {
		t.Fatalf("runHookPayload failed (code %d)", code1)
	}
	if !strings.Contains(out1, "PR #42") {
		t.Fatalf("expected system message confirming PR #42 proof attachment, got: %s", out1)
	}

	updatedBytes, _ := os.ReadFile(stateFile)
	updated := string(updatedBytes)
	if !strings.Contains(updated, "Implements Stripe webhook deduplication.") || !strings.Contains(updated, prMarkerStart) {
		t.Fatalf("expected merged PR body to contain both human summary and Nektar proof block:\n%s", updated)
	}

	// Second run on same PR must be 100% idempotent (exactly 1 marker block).
	_, _ = runHookPayload(t, runner, "claude-code", postPayload)
	updatedBytes2, _ := os.ReadFile(stateFile)
	if string(updatedBytes2) != updated {
		t.Fatalf("second auto-attach was not idempotent:\nfirst:\n%s\nsecond:\n%s", updated, string(updatedBytes2))
	}

	// Opt-out via NEKTAR_NO_AUTO_PR_PROOF=1 skips PR editing.
	t.Setenv("NEKTAR_NO_AUTO_PR_PROOF", "1")
	_ = os.WriteFile(stateFile, []byte(initialHumanBody), 0o600)
	_, _ = runHookPayload(t, runner, "claude-code", postPayload)
	afterOptOut, _ := os.ReadFile(stateFile)
	if strings.Contains(string(afterOptOut), prMarkerStart) {
		t.Fatalf("expected NEKTAR_NO_AUTO_PR_PROOF=1 to skip auto-PR decoration, got:\n%s", string(afterOptOut))
	}
}

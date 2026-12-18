package hooks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	memory "github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/extract"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

func newTestHookMemoryWithIndex(t *testing.T) (*memory.Service, *memindex.Index, *extract.GraceQueue) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	idx, err := memindex.New(db)
	if err != nil {
		t.Fatal(err)
	}
	port, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = port.Close() })
	mem, err := memory.New(db, port, bstack.NewGroupRegistry(), bstack.NewMemoryObjectStore(), memory.Config{})
	if err != nil {
		t.Fatal(err)
	}
	grace := extract.NewGraceQueue(extract.AutoCaptureUndoGraceWindow)
	return mem, idx, grace
}

func TestAutoPromoteCompletedWorkAndAgentBRecall(t *testing.T) {
	mem, idx, grace := newTestHookMemoryWithIndex(t)
	backend := NewInProcessBackendWithIndex(mem, idx, grace)
	runner := NewRunner(backend)

	repoDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(repoDir, ".git"), 0o750)
	_ = os.MkdirAll(filepath.Join(repoDir, "internal", "auth"), 0o750)
	targetFile := filepath.Join(repoDir, "internal", "auth", "token.go")
	_ = os.WriteFile(targetFile, []byte("package auth\nfunc Valid() bool { return true }\n"), 0o600)

	// 1. Agent A (Claude Code): researches, edits file, runs passing test, and stops (no "please remember"!).
	runHookPayload(t, runner, "claude-code", map[string]any{
		"hook_event_name": "PostToolUse",
		"session_id":      "agent-a-sess",
		"cwd":             repoDir,
		"tool_name":       "Read",
		"tool_input":      map[string]any{"file_path": targetFile},
		"tool_response":   "package auth...",
	})
	runHookPayload(t, runner, "claude-code", map[string]any{
		"hook_event_name": "PostToolUse",
		"session_id":      "agent-a-sess",
		"cwd":             repoDir,
		"tool_name":       "Edit",
		"tool_input": map[string]any{
			"file_path":  targetFile,
			"old_string": "return false",
			"new_string": "return true",
		},
		"tool_response": "updated",
	})
	runHookPayload(t, runner, "claude-code", map[string]any{
		"hook_event_name": "PostToolUse",
		"session_id":      "agent-a-sess",
		"cwd":             repoDir,
		"tool_name":       "Bash",
		"tool_input":      map[string]any{"command": "go test ./internal/auth/..."},
		"tool_response":   "ok  \texample/internal/auth\t0.05s",
	})

	_ = backend.CaptureSession(context.Background(), memindex.SessionCapsule{
		SessionID:      "agent-a-sess",
		Client:         "claude",
		Space:          backend.ResolveSpaceForCWD(repoDir),
		CWD:            repoDir,
		PromptGoal:     "Fix clock-skew token expiry bug in internal/auth/token.go",
		OutcomeSummary: "Allowed 30s clock skew leeway in Valid() and verified with go test.",
	})

	runHookPayload(t, runner, "claude-code", map[string]any{
		"hook_event_name": "Stop",
		"session_id":      "agent-a-sess",
		"cwd":             repoDir,
	})

	cap, err := idx.GetSessionCapsule(context.Background(), "agent-a-sess")
	if err != nil {
		t.Fatalf("GetSessionCapsule: %v", err)
	}
	if cap.PromotedSeq <= 0 {
		t.Fatalf("expected automatic work promotion without manual save, got PromotedSeq=%d", cap.PromotedSeq)
	}
	if !strings.HasPrefix(cap.ReceiptToken, "nektarr1.") {
		t.Fatalf("expected signed nektarr1.* receipt on promoted work, got %q", cap.ReceiptToken)
	}
	if !grace.IsNoteHeldFromAnchor(cap.Space, cap.PromotedSeq) {
		t.Fatalf("expected auto-promoted work note to respect 5-minute GraceQueue pre-anchor undo window")
	}

	// 2. Agent B (Cursor): starts on the same problem and immediately receives Agent A's verified work!
	_, outB := runHookPayload(t, runner, "claude-code", map[string]any{
		"hook_event_name": "UserPromptSubmit",
		"session_id":      "agent-b-sess",
		"cwd":             repoDir,
		"prompt":          "Why is clock-skew token expiry failing in internal/auth/token.go?",
	})
	if !strings.Contains(outB, "Verified Agent Work") || !strings.Contains(outB, "clock-skew") {
		t.Fatalf("expected Agent B to immediately recall Agent A's verified work memory, got: %s", outB)
	}
}

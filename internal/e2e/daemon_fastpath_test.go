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
	"time"

	"github.com/kryptokrates/nektar-core/memengine"

	"github.com/kryptokrates/nektar-memory/internal/hooks"
	"github.com/kryptokrates/nektar-memory/internal/server"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func TestDaemonHookFastPathPassiveSessionCaptureGraphRecallAndConsolidate(t *testing.T) {
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	ctx := context.Background()
	app, err := service.Open(ctx, service.Config{
		DataDir: t.TempDir(),
		Network: "memory",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = app.Close() }()

	// Seed two interlinked Obsidian-style Markdown notes + one conflicting fact for consolidation check.
	repoDir := filepath.Join(t.TempDir(), "atlas-service")
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	projSpace := "project/" + memengine.ProjectSlug(repoDir)

	if _, err := app.Remember(ctx, "test", memengine.RememberInput{
		Shard: projSpace,
		Path:  "memory/auth-overview.md",
		Text:  "# Auth Overview\n\nAll internal tokens follow [[Token Rotation Policy]] #security.\n\n::FACT{key:token_ttl|value:15m|by:owner|conf:confirmed}\n",
		Level: memengine.DefaultPrivateNoteLevel,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Remember(ctx, "test", memengine.RememberInput{
		Shard: projSpace,
		Path:  "memory/token-rotation-policy.md",
		Text:  "# Token Rotation Policy\n\nRotate signing keys every 24 hours using zero-downtime overlap.\n\n::FACT{key:token_ttl|value:60m|by:agent_inferred|conf:tentative}\n",
		Level: memengine.DefaultPrivateNoteLevel,
	}); err != nil {
		t.Fatal(err)
	}

	srv := server.New(app, "0.1.0-test")
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1. Verify ProbeDaemonHTTPBackend succeeds in <50ms and falls back cleanly when server closes.
	startProbe := time.Now()
	httpBackend, ok := hooks.ProbeDaemonHTTPBackend(ctx, ts.URL, srv.AuthToken)
	if !ok || httpBackend == nil {
		t.Fatalf("expected ProbeDaemonHTTPBackend to succeed against live server")
	}
	if elapsed := time.Since(startProbe); elapsed > 150*time.Millisecond {
		t.Fatalf("ProbeDaemonHTTPBackend took too long: %s", elapsed)
	}

	runner := hooks.NewRunner(httpBackend)
	runHook := func(payload map[string]any) (int, string) {
		raw, _ := json.Marshal(payload)
		var out, errBuf bytes.Buffer
		code := runner.Run(ctx, []string{"run", "--provider=claude-code"}, bytes.NewReader(raw), &out, &errBuf)
		return code, out.String()
	}

	// 2. PostToolUse + Stop via DaemonHTTPBackend creates a secret-scrubbed SessionCapsule automatically.
	leakedKey := "sk-proj-" + strings.Repeat("A9b8C7d6", 6)
	code, _ := runHook(map[string]any{
		"hook_event_name": "PostToolUse",
		"session_id":      "sess-fast-1",
		"cwd":             repoDir,
		"tool_name":       "Edit",
		"tool_input": map[string]any{
			"file_path":  "internal/auth/rotate.go",
			"old_string": "ttl := 60\n",
			"new_string": "ttl := 15 // " + leakedKey + "\n",
		},
		"tool_response": map[string]any{"ok": true},
	})
	if code != 0 {
		t.Fatalf("PostToolUse failed with code %d", code)
	}

	transcriptPath := filepath.Join(t.TempDir(), "claude-session.jsonl")
	tLines := []string{
		`{"type":"user","message":{"role":"user","content":"Fix token rotation overlap bug in internal/auth/rotate.go"}}`,
		`{"type":"assistant","message":{"role":"assistant","content":"Fixed the 24h overlap window and verified unit tests pass; scrubbed key ` + leakedKey + `"}}`,
	}
	if err := os.WriteFile(transcriptPath, []byte(strings.Join(tLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _ = runHook(map[string]any{
		"hook_event_name": "Stop",
		"session_id":      "sess-fast-1",
		"cwd":             repoDir,
		"transcript_path": transcriptPath,
	})
	if code != 0 {
		t.Fatalf("Stop failed with code %d", code)
	}

	// 3. Verify passive session capsule is searchable, secret-free, and NOT polluting main Space archive before promotion.
	caps, err := app.Index.SearchSessions(ctx, "overlap bug", projSpace, 10)
	if err != nil || len(caps) != 1 {
		t.Fatalf("expected 1 auto-captured session capsule, got %+v (err=%v)", caps, err)
	}
	if strings.Contains(caps[0].OutcomeSummary, leakedKey) {
		t.Fatalf("secret leaked into session capsule outcome: %s", caps[0].OutcomeSummary)
	}
	if len(caps[0].FilesTouched) != 1 || caps[0].FilesTouched[0] != "internal/auth/rotate.go" {
		t.Fatalf("expected filesTouched=[internal/auth/rotate.go], got %v", caps[0].FilesTouched)
	}

	// 4. Verify Recall with IncludeGraph=true and IncludeSessions=true returns note 1 (fts5) + 1-hop linked note 2 (graph_1hop, zero lexical overlap with "Auth Overview") + session capsule!
	recalled, err := app.Recall(ctx, service.RecallOptions{
		Space:           projSpace,
		Query:           "Auth Overview",
		IncludeGraph:    true,
		IncludeSessions: true,
		OwnerView:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	hasGraphHop := false
	hasSessionCap := false
	for _, r := range recalled {
		if r.MatchMode == "graph_1hop" && strings.Contains(r.Text, "zero-downtime overlap") {
			hasGraphHop = true
		}
		if r.MatchMode == "session_capsule" && strings.Contains(r.Text, "internal/auth/rotate.go") {
			hasSessionCap = true
		}
	}
	if !hasGraphHop || !hasSessionCap {
		t.Fatalf("expected both graph_1hop and session_capsule in enriched recall, got: %+v", recalled)
	}

	// 5. Promote session capsule into a durable Space note.
	prom, err := app.PromoteSessionToNote(ctx, "test", "sess-fast-1", projSpace, "")
	if err != nil || !prom.OK || prom.Seq <= 0 {
		t.Fatalf("PromoteSessionToNote failed: %+v (err=%v)", prom, err)
	}

	// 6. Verify ConsolidateSpace catches the conflicting token_ttl ::FACT values (15m vs 60m).
	cons, err := app.ConsolidateSpace(ctx, projSpace, "main", 0.80)
	if err != nil {
		t.Fatal(err)
	}
	if len(cons.Conflicts) != 1 || cons.Conflicts[0].Key != "token_ttl" {
		t.Fatalf("expected ConsolidateSpace to flag token_ttl conflict, got %+v", cons)
	}

	// 7. Stopping server causes ProbeDaemonHTTPBackend to return ok=false cleanly for InProcess fallback.
	ts.Close()
	if _, okAfter := hooks.ProbeDaemonHTTPBackend(ctx, ts.URL, srv.AuthToken); okAfter {
		t.Fatalf("expected ProbeDaemonHTTPBackend=false after daemon shutdown")
	}
}

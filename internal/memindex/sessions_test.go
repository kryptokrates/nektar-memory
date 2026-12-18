package memindex

import (
	"context"
	"testing"
)

func TestSessionCapsulesUpsertMergeSearchPromoteAndDelete(t *testing.T) {
	ctx := context.Background()
	idx := newTestIndex(t)

	// Initial PreCompact capture
	err := idx.UpsertSessionCapsule(ctx, SessionCapsule{
		SessionID:    "sess-win-sandbox-1",
		Client:       "claude",
		Space:        "project/nektar",
		CWD:          "/repo/nektar",
		Branch:       "fix/windows-sandbox",
		PromptGoal:   "Fix Windows sandbox CreateProcessSecurityEnvironment error",
		FilesTouched: []string{"internal/hooks/runner.go"},
		CommandsRun:  []string{"go test ./internal/hooks/..."},
		ToolCount:    3,
		CreatedUnix:  1700000100,
		UpdatedUnix:  1700000150,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Follow-up Stop capture merges new files/commands and updates outcome while preserving CreatedUnix.
	err = idx.UpsertSessionCapsule(ctx, SessionCapsule{
		SessionID:      "sess-win-sandbox-1",
		Client:         "claude",
		Space:          "project/nektar",
		FilesTouched:   []string{"internal/hooks/runner.go", "cmd/nektar-memory/main.go"},
		CommandsRun:    []string{"go vet ./..."},
		OutcomeSummary: "Wired DaemonHTTPBackend loopback probe with <20ms health fallback.",
		ToolCount:      7,
		UpdatedUnix:    1700000300,
	})
	if err != nil {
		t.Fatal(err)
	}

	got, err := idx.GetSessionCapsule(ctx, "sess-win-sandbox-1")
	if err != nil {
		t.Fatal(err)
	}
	if got.CreatedUnix != 1700000100 || len(got.FilesTouched) != 2 || len(got.CommandsRun) != 2 || got.ToolCount != 7 {
		t.Fatalf("unexpected merged capsule: %+v", got)
	}

	hits, err := idx.SearchSessions(ctx, "DaemonHTTPBackend sandbox", "project/nektar", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].SessionID != "sess-win-sandbox-1" {
		t.Fatalf("expected FTS5 session hit, got %+v", hits)
	}

	if err := idx.MarkSessionPromoted(ctx, "sess-win-sandbox-1", 42); err != nil {
		t.Fatal(err)
	}
	got2, _ := idx.GetSessionCapsule(ctx, "sess-win-sandbox-1")
	if got2.PromotedSeq != 42 {
		t.Fatalf("expected promotedSeq=42, got %d", got2.PromotedSeq)
	}

	if err := idx.DeleteSessionCapsule(ctx, "sess-win-sandbox-1"); err != nil {
		t.Fatal(err)
	}
	if idx.CountSessions(ctx, "project/nektar") != 0 {
		t.Fatalf("expected 0 sessions after delete")
	}
}

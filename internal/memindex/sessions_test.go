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

func TestUnpromotedCapsule14DayTTLPreservesPromotedLibrary(t *testing.T) {
	ctx := context.Background()
	idx := newTestIndex(t)

	const baseUnix int64 = 1700000000

	// Layer-2 unpromoted discarded dead-end at T=0.
	if err := idx.UpsertSessionCapsule(ctx, SessionCapsule{
		SessionID:         "sess-old-dead-end",
		Client:            "claude-code",
		Space:             "project/nektar",
		PromptGoal:        "Try obsolete regex parser",
		DiscardedAttempts: []string{"go test ./internal/parser/... (fail)"},
		MemoryLayer:       2,
		QualityTier:       "discarded",
		CreatedUnix:       baseUnix,
		UpdatedUnix:       baseUnix,
	}); err != nil {
		t.Fatal(err)
	}

	// Layer-3 promoted Library solution at T=0 (must survive 14-day TTL indefinitely).
	if err := idx.UpsertSessionCapsule(ctx, SessionCapsule{
		SessionID:      "sess-promoted-library",
		Client:         "claude-code",
		Space:          "project/nektar",
		PromptGoal:     "Fix parser boundary handling",
		OutcomeSummary: "Verified with unit suite.",
		PromotedSeq:    7,
		MemoryLayer:    3,
		QualityTier:    "practical_verified",
		CreatedUnix:    baseUnix,
		UpdatedUnix:    baseUnix,
	}); err != nil {
		t.Fatal(err)
	}

	// New session arrives 15 days later -> triggers 14-day TTL cleanup of unpromoted rows only.
	if err := idx.UpsertSessionCapsule(ctx, SessionCapsule{
		SessionID:   "sess-fresh-work",
		Client:      "cursor",
		Space:       "project/nektar",
		PromptGoal:  "Add benchmark coverage",
		CreatedUnix: baseUnix + UnpromotedCapsuleTTLSeconds + 86400,
		UpdatedUnix: baseUnix + UnpromotedCapsuleTTLSeconds + 86400,
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := idx.GetSessionCapsule(ctx, "sess-old-dead-end"); err == nil {
		t.Fatalf("expected unpromoted session older than 14 days to expire")
	}
	libCap, err := idx.GetSessionCapsule(ctx, "sess-promoted-library")
	if err != nil {
		t.Fatalf("expected promoted Layer-3 Library session to survive 14-day TTL: %v", err)
	}
	if libCap.PromotedSeq != 7 || libCap.QualityTier != "practical_verified" {
		t.Fatalf("unexpected promoted capsule state: %+v", libCap)
	}
}

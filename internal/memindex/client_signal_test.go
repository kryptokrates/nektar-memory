package memindex

import (
	"context"
	"testing"
	"time"

	"github.com/kryptokrates/nektar-core/store"
)

func TestClientSignalsCanonicalizesAliasesAndConvertsMillis(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = db.Close() }()
	ix, err := New(db)
	if err != nil {
		t.Fatalf("open index: %v", err)
	}

	t1 := time.Now().Add(-10 * time.Minute).Unix()
	t2 := time.Now().Add(-2 * time.Minute).Unix()

	for _, sc := range []SessionCapsule{
		{SessionID: "s1", Client: "claude-code", Space: "proj", PromptGoal: "fix bug", UpdatedUnix: t1},
		{SessionID: "s2", Client: "dock:claude", Space: "proj", PromptGoal: "add test", UpdatedUnix: t2},
		{SessionID: "s3", Client: "codex", Space: "proj", PromptGoal: "review pr", UpdatedUnix: t1},
	} {
		if err := ix.UpsertSessionCapsule(ctx, sc); err != nil {
			t.Fatalf("upsert %s: %v", sc.SessionID, err)
		}
	}

	sigs, err := ix.ClientSignals(ctx)
	if err != nil {
		t.Fatalf("ClientSignals: %v", err)
	}
	byID := make(map[string]ClientSignal, len(sigs))
	for _, s := range sigs {
		byID[s.Client] = s
	}
	claude, ok := byID["claude"]
	if !ok {
		t.Fatalf("expected merged 'claude' signal, got %+v", sigs)
	}
	if claude.Sessions != 2 {
		t.Fatalf("expected claude sessions=2, got %d", claude.Sessions)
	}
	if claude.LastSeenAt < t2*1000 {
		t.Fatalf("expected claude LastSeenAt >= %d ms, got %d", t2*1000, claude.LastSeenAt)
	}
	codex, ok := byID["codex"]
	if !ok || codex.Sessions != 1 || codex.LastSeenAt < t1*1000 {
		t.Fatalf("unexpected codex signal: %+v", codex)
	}
}

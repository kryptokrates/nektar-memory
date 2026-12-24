package memindex

import (
	"context"
	"testing"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
)

func TestMemIndexFTS5PrivacyAndSpaceState(t *testing.T) {
	ctx := context.Background()
	db, err := store.OpenWithMigrations(":memory:", Migration)
	if err != nil {
		t.Fatalf("store.OpenWithMigrations: %v", err)
	}
	defer func() { _ = db.Close() }()

	idx, err := New(db)
	if err != nil {
		t.Fatalf("memindex.New: %v", err)
	}

	// Private L25 note IS indexed in FTS5.
	if err := idx.IndexFragment(ctx, "project/alpha", 1, 25, "NOTES.md#arch", "PostgreSQL failover RTO is 42 seconds."); err != nil {
		t.Fatalf("IndexFragment L25: %v", err)
	}
	// Locked L80 note MUST NEVER be indexed into unencrypted FTS5.
	if err := idx.IndexFragment(ctx, "project/alpha", 2, memengine.LockedNoteLevel, "NOTES.md#vault", "Top secret M&A valuation 99 million USD."); err != nil {
		t.Fatalf("IndexFragment L80: %v", err)
	}

	hits, err := idx.SearchFTSV2(ctx, "PostgreSQL failover RTO", "project/alpha", 10)
	if err != nil || len(hits) != 1 || hits[0].Seq != 1 {
		t.Fatalf("expected 1 FTS5 hit on seq 1, got hits=%+v err=%v", hits, err)
	}
	secretHits, err := idx.SearchFTSV2(ctx, "valuation million secret", "", 10)
	if err != nil || len(secretHits) != 0 {
		t.Fatalf("PRIVACY VIOLATION: Locked L80 note appeared in FTS5 search: %+v", secretHits)
	}

	// Space states + access log ring.
	if err := idx.SetSpaceState(ctx, "project/alpha", SpacePaused); err != nil {
		t.Fatal(err)
	}
	if st := idx.GetSpaceState(ctx, "project/alpha"); st != SpacePaused {
		t.Fatalf("expected paused state, got %q", st)
	}
	if err := idx.RecordAccess(ctx, AccessLogRecord{
		Client: "mcp:universal",
		Op:     "read",
		Shard:  "project/alpha",
		Seq:    1,
		Tool:   "recall",
	}); err != nil {
		t.Fatal(err)
	}
	logs, err := idx.ListAccessLog(ctx, 10)
	if err != nil || len(logs) != 1 || logs[0].Client != "mcp:universal" {
		t.Fatalf("unexpected access logs: %+v err=%v", logs, err)
	}
}

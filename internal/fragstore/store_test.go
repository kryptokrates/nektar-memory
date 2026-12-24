package fragstore

import (
	"context"
	"database/sql"
	"testing"

	"github.com/kryptokrates/nektar-core/store"
)

func TestAuthorityFragmentEventsAppendOnlyHistory(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.ApplyMigrations(Migration); err != nil {
		t.Fatalf("ApplyMigrations: %v", err)
	}

	const space = "project-auth"
	const seq int64 = 7

	// 1. Pin at t=100
	if err := SetAuthorityFragment(ctx, db, AuthorityFragmentRow{
		Shard: space, Seq: seq, HDP: "AAA", SignerPub: "pub1", PinnedUnix: 100,
	}, true); err != nil {
		t.Fatalf("pin t=100: %v", err)
	}
	// 2. Unpin at t=200
	if err := SetAuthorityFragment(ctx, db, AuthorityFragmentRow{
		Shard: space, Seq: seq, PinnedUnix: 200,
	}, false); err != nil {
		t.Fatalf("unpin t=200: %v", err)
	}
	// 3. Re-pin at t=300
	if err := SetAuthorityFragment(ctx, db, AuthorityFragmentRow{
		Shard: space, Seq: seq, HDP: "BBB", SignerPub: "pub2", PinnedUnix: 300,
	}, true); err != nil {
		t.Fatalf("re-pin t=300: %v", err)
	}
	// 4. Transactional unpin at t=400 (plus idempotent second call that must not duplicate event)
	if err := db.WriteTx(ctx, func(tx *sql.Tx) error {
		if err := UnpinAuthorityFragmentTx(ctx, tx, space, seq, 400); err != nil {
			return err
		}
		return UnpinAuthorityFragmentTx(ctx, tx, space, seq, 450)
	}); err != nil {
		t.Fatalf("UnpinAuthorityFragmentTx: %v", err)
	}

	events := ListAuthorityFragmentEvents(ctx, db, space)
	if len(events) != 4 {
		t.Fatalf("len(ListAuthorityFragmentEvents) = %d, want 4; events=%+v", len(events), events)
	}
	want := []struct {
		pinned bool
		hdp    string
		signer string
		ts     int64
	}{
		{true, "aaa", "pub1", 100},
		{false, "", "", 200},
		{true, "bbb", "pub2", 300},
		{false, "", "", 400},
	}
	for i, w := range want {
		ev := events[i]
		if ev.Shard != space || ev.Seq != seq || ev.Pinned != w.pinned || ev.HDP != w.hdp || ev.SignerPub != w.signer || ev.EventUnix != w.ts {
			t.Fatalf("event[%d] = %+v, want %+v", i, ev, w)
		}
	}

	checks := []struct {
		asOf int64
		want bool
	}{
		{50, false},
		{100, true},
		{150, true},
		{200, false},
		{250, false},
		{300, true},
		{350, true},
		{400, false},
		{500, false},
	}
	for _, tc := range checks {
		if got := IsAuthorityFragmentAt(ctx, db, space, seq, tc.asOf); got != tc.want {
			t.Fatalf("IsAuthorityFragmentAt(%d) = %v, want %v", tc.asOf, got, tc.want)
		}
	}
	if IsAuthorityFragment(ctx, db, space, seq) {
		t.Fatal("IsAuthorityFragment projection should be false after unpin at t=400")
	}
}

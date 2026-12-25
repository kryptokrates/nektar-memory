package memindex

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
)

func openTestMemIndex(t *testing.T) (*store.DB, *Index) {
	t.Helper()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	idx, err := New(db)
	if err != nil {
		t.Fatalf("memindex.New: %v", err)
	}
	return db, idx
}

func TestShingleManifoldVersionDeterminismAndNoEviction(t *testing.T) {
	ctx := context.Background()
	db, idx := openTestMemIndex(t)
	const space = "project-large"

	wantMV := ShingleManifoldVersion()
	if len(wantMV) != 32 {
		t.Fatalf("ShingleManifoldVersion() length = %d, want 32 hex chars (%q)", len(wantMV), wantMV)
	}
	if again := ShingleManifoldVersion(); again != wantMV {
		t.Fatalf("ShingleManifoldVersion() non-deterministic: %q != %q", again, wantMV)
	}

	targetBody := "Deduplicated Stripe webhook event.id with atomic idempotency key before capture."
	if err := idx.IndexFragment(ctx, space, 1, memengine.DefaultPrivateNoteLevel, "memory/webhook.md", targetBody); err != nil {
		t.Fatalf("IndexFragment(1): %v", err)
	}

	// Seed 4,200 total shingle rows (seq 2..4200 filler) in one transaction so seq 1 would be
	// silently evicted under any legacy ORDER BY seq DESC LIMIT 4000 cap.
	if err := db.WriteTx(ctx, func(tx *sql.Tx) error {
		for seq := int64(2); seq <= 4200; seq++ {
			body := fmt.Sprintf("Kubernetes ingress nginx annotation manifest deployment replica %d", seq)
			if err := indexShinglesTx(ctx, tx, space, seq, fmt.Sprintf("k8s/doc-%d.md", seq), body); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed 4200 shingles: %v", err)
	}

	hits, err := idx.searchShingleCosine(ctx, "customers billed twice stripe webhook idempotency", space, 0, 5)
	if err != nil {
		t.Fatalf("searchShingleCosine: %v", err)
	}
	foundTarget := false
	for _, h := range hits {
		if h.ManifoldVersion != wantMV {
			t.Fatalf("hit manifold_version = %q, want %q", h.ManifoldVersion, wantMV)
		}
		if h.Seq == 1 {
			foundTarget = true
		}
	}
	if !foundTarget {
		t.Fatalf("expected seq=1 beyond 4000-row window to be recalled, got %+v", hits)
	}

	// Inject a stale-version shingle with identical target vector plus legacy v1 tables & backfill flag.
	targetVec := ComputeShingleVec(targetBody)
	if err := db.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO memory_shingles(shard, seq, path, vec, manifold_version) VALUES (?, ?, ?, ?, ?)`,
			space, 9999, "stale/old.md", targetVec, "stale-v0"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `CREATE TABLE memory_docs_fts(body TEXT)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `CREATE TABLE session_capsules_fts(body TEXT)`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO memindex_meta(key, value) VALUES ('hybrid_v2_backfilled', '1')`)
		return err
	}); err != nil {
		t.Fatalf("inject stale version and legacy tables: %v", err)
	}

	// Even before ensureManifoldVersion runs, searchShingleCosine must exclude mismatched manifold_version.
	preHits, err := idx.searchShingleCosine(ctx, "customers billed twice stripe webhook idempotency", space, 0, 10)
	if err != nil {
		t.Fatalf("searchShingleCosine(pre-purge): %v", err)
	}
	for _, h := range preHits {
		if h.Seq == 9999 {
			t.Fatalf("stale-version row seq=9999 leaked into searchShingleCosine results: %+v", preHits)
		}
	}

	if err := idx.ensureManifoldVersion(ctx); err != nil {
		t.Fatalf("ensureManifoldVersion: %v", err)
	}

	rdb, unlock := db.ReadConn()
	defer unlock()
	var staleRows, legacyDocs, legacySess, legacyFlag int
	var storedMV string
	_ = rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM memory_shingles WHERE seq = 9999`).Scan(&staleRows)
	_ = rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='memory_docs_fts'`).Scan(&legacyDocs)
	_ = rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='session_capsules_fts'`).Scan(&legacySess)
	_ = rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM memindex_meta WHERE key='hybrid_v2_backfilled'`).Scan(&legacyFlag)
	_ = rdb.QueryRowContext(ctx, `SELECT value FROM memindex_meta WHERE key='shingle_manifold_version'`).Scan(&storedMV)
	if staleRows != 0 || legacyDocs != 0 || legacySess != 0 || legacyFlag != 0 {
		t.Fatalf("ensureManifoldVersion left remnants: staleRows=%d legacyDocs=%d legacySess=%d legacyFlag=%d",
			staleRows, legacyDocs, legacySess, legacyFlag)
	}
	if storedMV != wantMV {
		t.Fatalf("stored shingle_manifold_version = %q, want %q", storedMV, wantMV)
	}
}

func TestSearchHybridRRFRepeatabilityAndMaxSeq(t *testing.T) {
	ctx := context.Background()
	_, idx := openTestMemIndex(t)
	const space = "project-repeat"
	wantMV := ShingleManifoldVersion()

	seed := []struct {
		seq  int64
		path string
		body string
	}{
		{1, "db/wal.md", "SQLite WAL checkpoint stall fixed via passive pragma interval tuning in internal/db/wal.go."},
		{2, "db/pool.md", "SQLite read connection pool limits prevent stall during heavy checkpoint traffic."},
		{3, "auth/jwt.md", "JWT refresh rotation verifies issuer audience claims before minting new tokens."},
		{4, "billing/stripe.md", "Stripe webhook event deduplication prevents double customer charges."},
		{5, "db/timeout.md", "SQLite busy timeout increased to 5000ms for WAL write contention spikes."},
	}
	for _, n := range seed {
		if err := idx.IndexFragment(ctx, space, n.seq, memengine.DefaultPrivateNoteLevel, n.path, n.body); err != nil {
			t.Fatalf("IndexFragment(%d): %v", n.seq, err)
		}
	}

	base, err := idx.SearchHybridRRF(ctx, HybridQuery{
		Query:  "sqlite wal stall",
		Shard:  space,
		MaxSeq: 5,
		Limit:  5,
	})
	if err != nil {
		t.Fatalf("SearchHybridRRF(base): %v", err)
	}
	if len(base) == 0 {
		t.Fatal("expected non-empty base results for MaxSeq=5")
	}
	for _, h := range base {
		if h.Seq > 5 {
			t.Fatalf("MaxSeq=5 leaked future seq=%d", h.Seq)
		}
		if h.ManifoldVersion != wantMV {
			t.Fatalf("hit ManifoldVersion=%q, want %q", h.ManifoldVersion, wantMV)
		}
	}

	// Insert 30 IDF-shifting competing notes at seq 6..35 repeating every query term heavily.
	for seq := int64(6); seq <= 35; seq++ {
		body := fmt.Sprintf("sqlite sqlite sqlite wal wal wal stall stall stall future note %d internal/db/wal.go", seq)
		if err := idx.IndexFragment(ctx, space, seq, memengine.DefaultPrivateNoteLevel, fmt.Sprintf("future/n%d.md", seq), body); err != nil {
			t.Fatalf("IndexFragment(%d): %v", seq, err)
		}
	}

	missingRepo := filepath.Join(t.TempDir(), "missing-repo")
	after, err := idx.SearchHybridRRF(ctx, HybridQuery{
		Query:  "sqlite wal stall",
		Shard:  space,
		MaxSeq: 5,
		CWD:    missingRepo,
		Limit:  5,
	})
	if err != nil {
		t.Fatalf("SearchHybridRRF(after): %v", err)
	}

	type snap struct {
		Shard           string
		Seq             int64
		Path            string
		Rank            float64
		ManifoldVersion string
	}
	toSnap := func(hs []SearchHit) []snap {
		out := make([]snap, len(hs))
		for i, h := range hs {
			out[i] = snap{Shard: h.Shard, Seq: h.Seq, Path: h.Path, Rank: h.Rank, ManifoldVersion: h.ManifoldVersion}
		}
		return out
	}
	if !reflect.DeepEqual(toSnap(base), toSnap(after)) {
		t.Fatalf("MaxSeq=5 ranking drifted after future writes:\nbefore=%+v\nafter =%+v", toSnap(base), toSnap(after))
	}
}

func TestReindexManifoldSkipsLocked(t *testing.T) {
	ctx := context.Background()
	db, idx := openTestMemIndex(t)
	const space = "project-reindex"

	docs := []struct {
		Shard string
		Seq   int64
		Level int
		Path  string
		Body  string
	}{
		{space, 1, memengine.DefaultPrivateNoteLevel, "a.md", "Safe working note\n> [!LOCK]\n> secret-token-value\n\nPublic detail."},
		{space, 2, memengine.LockedNoteLevel, "locked.md", "Top secret locked vault body should never be shingled."},
	}
	if err := idx.ReindexManifold(ctx, docs); err != nil {
		t.Fatalf("ReindexManifold: %v", err)
	}

	rdb, unlock := db.ReadConn()
	defer unlock()
	var lockedCount, safeCount int
	var mv string
	_ = rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM memory_shingles WHERE shard = ? AND seq = 2`, space).Scan(&lockedCount)
	_ = rdb.QueryRowContext(ctx, `SELECT COUNT(*), MAX(manifold_version) FROM memory_shingles WHERE shard = ? AND seq = 1`, space).Scan(&safeCount, &mv)
	if lockedCount != 0 {
		t.Fatalf("Locked Vault note seq=2 was indexed into memory_shingles")
	}
	if safeCount != 1 || mv != ShingleManifoldVersion() {
		t.Fatalf("safe note count=%d mv=%q, want count=1 mv=%q", safeCount, mv, ShingleManifoldVersion())
	}
}

func TestMigrationAddsManifoldVersionBeforeIndex(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "legacy-mem.sqlite"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	// Simulate an older DB where memory_shingles predates the manifold_version column.
	if err := db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TABLE memory_shingles (
			shard TEXT NOT NULL,
			seq   INTEGER NOT NULL,
			path  TEXT NOT NULL DEFAULT '',
			vec   BLOB NOT NULL,
			PRIMARY KEY (shard, seq)
		)`)
		return err
	}); err != nil {
		t.Fatalf("seed legacy memory_shingles: %v", err)
	}

	idx, err := New(db)
	if err != nil {
		t.Fatalf("memindex.New on legacy memory_shingles: %v", err)
	}
	if err := idx.IndexFragment(ctx, "legacy-space", 1, memengine.DefaultPrivateNoteLevel, "a.md", "legacy migration check"); err != nil {
		t.Fatalf("IndexFragment after migration: %v", err)
	}
}

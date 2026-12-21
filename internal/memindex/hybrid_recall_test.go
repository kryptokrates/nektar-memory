package memindex

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
)

func TestHybridRRF_ZeroKeywordParaphraseCodeGraphAndLockPrivacy(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	idx, err := New(db)
	if err != nil {
		t.Fatalf("memindex.New: %v", err)
	}

	const space = "project-saas"

	// Seed 15 realistic engineering noise notes across other subsystems.
	noiseNotes := []struct {
		seq  int64
		path string
		body string
	}{
		{1, "memory/work/2026-12-01-s1.md", "Configured GitHub Actions caching for Go modules in `.github/workflows/ci.yml` to shave 40s off CI runs."},
		{2, "memory/work/2026-12-02-s2.md", "Fixed dark-mode button contrast on `web/components/Navbar.tsx` using CSS custom properties."},
		{3, "memory/work/2026-12-03-s3.md", "Switched SQLite WAL checkpoint interval in `internal/storage/wal.go` (`ConfigurePragma`) to avoid write stalls."},
		{4, "memory/work/2026-12-04-s4.md", "Added `--json` output flag to `cmd/cli/status.go` for non-TTY scripting pipelines."},
		{5, "memory/work/2026-12-05-s5.md", "Refactored JWT cookie expiry validation in `internal/auth/middleware.go` (`VerifySessionCookie`)."},
		{6, "memory/work/2026-12-06-s6.md", "Documented local Docker Compose Redis port mapping in `docs/local-dev.md`."},
		{7, "memory/work/2026-12-07-s7.md", "Fixed nil pointer panic in `internal/search/indexer.go` when parsing empty frontmatter YAML."},
		{8, "memory/work/2026-12-08-s8.md", "Added gzip precompression check in `site/build.mjs` so static assets stay under 250 KB."},
		{9, "memory/work/2026-12-09-s9.md", "Normalized Windows backslashes in `internal/sync/watcher.go` (`normalizeRelPath`)."},
		{10, "memory/work/2026-12-10-s10.md", "Pinnedgolangci-lint v1.64 in Makefile and resolved unused parameter warnings in `pkg/httpx/client.go`."},
		{11, "memory/work/2026-12-11-s11.md", "Added Prometheus histogram buckets for `/v1/health` and `/readyz` latency monitoring."},
		{12, "memory/work/2026-12-12-s12.md", "Implemented exponential jitter backoff in `internal/notify/email.go` (`SendWelcomeEmail`) on SMTP 429."},
		{13, "memory/work/2026-12-13-s13.md", "Cleaned up deprecated feature flags in `internal/config/flags.go` (`LegacyDashboardEnabled`)."},
		{14, "memory/work/2026-12-14-s14.md", "Fixed timezone UTC truncation in `internal/reports/export_csv.go` (`FormatReportRow`) for monthly summaries."},
		{15, "memory/work/2026-12-15-s15.md", "Known issue tracker: updated onboarding checklist for new customer support engineers in `docs/support.md`."},
	}
	for _, n := range noiseNotes {
		if err := idx.IndexFragment(ctx, space, n.seq, memengine.DefaultPrivateNoteLevel, n.path, n.body); err != nil {
			t.Fatalf("IndexFragment(%d): %v", n.seq, err)
		}
	}

	// Target Note (Seq 42): Agent A's verified fix — shares ZERO literal English words with "Why are customers getting billed twice?"
	const targetSeq int64 = 42
	targetBody := "# Verified Agent Work — Webhook Event Deduplication\n\n" +
		"Deduplicated Stripe `event.id` in `HandleWebhook` (`internal/payments/webhook.go`) using an atomic idempotency key insert before capture."
	if err := idx.IndexFragment(ctx, space, targetSeq, memengine.DefaultPrivateNoteLevel, "memory/work/2026-12-18-stripe.md", targetBody); err != nil {
		t.Fatalf("IndexFragment(target): %v", err)
	}

	// 1. Query 1: Pure Zero-Keyword Concept Paraphrase ("Why are customers getting billed twice?")
	start := time.Now()
	hits1, err := idx.SearchHybridRRF(ctx, HybridQuery{
		Query: "Why are customers getting billed twice?",
		Shard: space,
		Limit: 5,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("SearchHybridRRF(Query 1): %v", err)
	}
	if len(hits1) == 0 || hits1[0].Seq != targetSeq {
		t.Fatalf("Query 1 (zero-keyword paraphrase) expected Seq %d at Rank #1, got hits=%+v", targetSeq, hits1)
	}
	budget := 25 * time.Millisecond
	if os.Getenv("CI") != "" {
		budget = 250 * time.Millisecond // -race on 2-vCPU CI runners adds 3-5x instrumentation overhead
	}
	if elapsed > budget {
		t.Fatalf("Query 1 exceeded latency budget: %v (want <= %v)", elapsed, budget)
	}

	// 2. Query 2: Vague prompt ("check if there is a known issue here") + Active Workspace File in same module (`internal/payments/refund.go`)
	// Note #15 explicitly contains "Known issue", yet Signal 2 (module `internal/payments` co-change anchor) + RRF must surface Seq 42!
	hits2, err := idx.SearchHybridRRF(ctx, HybridQuery{
		Query:       "check if there is a known issue here",
		Shard:       space,
		ActiveFiles: []string{"internal/payments/refund.go"},
		Limit:       5,
	})
	if err != nil {
		t.Fatalf("SearchHybridRRF(Query 2): %v", err)
	}
	if len(hits2) == 0 || hits2[0].Seq != targetSeq {
		t.Fatalf("Query 2 (code-graph module co-change) expected Seq %d at Rank #1, got hits=%+v", targetSeq, hits2)
	}

	// 3b. Anti-Hijack Check: Specific query about another module ("JWT cookie expiry") MUST recall Seq 5
	// even while ActiveFiles points to `internal/payments/refund.go`!
	hitsAntiHijack, err := idx.SearchHybridRRF(ctx, HybridQuery{
		Query:       "how does JWT cookie expiry work?",
		Shard:       space,
		ActiveFiles: []string{"internal/payments/refund.go"},
		Limit:       3,
	})
	if err != nil || len(hitsAntiHijack) == 0 || hitsAntiHijack[0].Seq != 5 {
		t.Fatalf("Anti-hijack query expected Seq 5 (auth middleware) at Rank #1, got hits=%+v err=%v", hitsAntiHijack, err)
	}
	hits3, err := idx.SearchHybridRRF(ctx, HybridQuery{
		Query: "regression near HandleWebhook",
		Shard: space,
		Limit: 3,
	})
	if err != nil || len(hits3) == 0 || hits3[0].Seq != targetSeq {
		t.Fatalf("Query 3 (CamelCase symbol anchor) expected Seq %d at Rank #1, got hits=%+v err=%v", targetSeq, hits3, err)
	}

	// 4. Privacy Invariant: Level-80 Locked notes and inline `> [!LOCK]` callouts MUST NEVER enter FTSv2, code_anchors, or shingles!
	const lockedSeq int64 = 99
	if err := idx.IndexFragment(ctx, space, lockedSeq, memengine.LockedNoteLevel, "vault/secret.md",
		"UltraSecretProjectOmega HandleUltraSecret (`internal/secret/omega.go`) billed twice stripe"); err != nil {
		t.Fatalf("IndexFragment(locked L80): %v", err)
	}
	const inlineLockSeq int64 = 100
	if err := idx.IndexFragment(ctx, space, inlineLockSeq, memengine.DefaultPrivateNoteLevel, "notes/mixed.md",
		"Public heading about general architecture.\n\n> [!LOCK]\n> HiddenCalloutZebraOmega99 (`internal/secret/callout.go`)\n"); err != nil {
		t.Fatalf("IndexFragment(inline [!LOCK]): %v", err)
	}

	rdb, unlock := db.ReadConn()
	for _, tbl := range []string{"memory_docs_fts_v2", "memory_code_anchors", "memory_shingles"} {
		var cnt int
		if err := rdb.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+tbl+" WHERE seq = ?", lockedSeq).Scan(&cnt); err != nil {
			unlock()
			t.Fatalf("count %s for lockedSeq: %v", tbl, err)
		}
		if cnt != 0 {
			unlock()
			t.Fatalf("PRIVACY LEAK: Level-80 locked note seq=%d appeared %d time(s) in %s!", lockedSeq, cnt, tbl)
		}
	}
	var leakedBody string
	_ = rdb.QueryRowContext(ctx, `SELECT body FROM memory_docs_fts_v2 WHERE seq = ?`, inlineLockSeq).Scan(&leakedBody)
	unlock()

	if strings.Contains(leakedBody, "HiddenCalloutZebraOmega99") {
		t.Fatalf("PRIVACY LEAK: inline > [!LOCK] callout content leaked into memory_docs_fts_v2: %q", leakedBody)
	}
	leakHits, _ := idx.SearchHybridRRF(ctx, HybridQuery{Query: "HiddenCalloutZebraOmega99", Shard: space, Limit: 5})
	if len(leakHits) != 0 {
		t.Fatalf("PRIVACY LEAK: inline > [!LOCK] token matched via SearchHybridRRF: %+v", leakHits)
	}
}

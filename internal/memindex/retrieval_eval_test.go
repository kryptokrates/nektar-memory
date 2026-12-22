package memindex

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kryptokrates/nektar-core/store"
)

// TestRetrievalEval_RecallAt5MRRStaleAndPrivacy is a deterministic, zero-LLM retrieval
// evaluation benchmark (Hamel Husain Evals FAQ: binary pass-all + traditional IR metrics
// Recall@1, Recall@5, and MRR before ever touching generation).
func TestRetrievalEval_RecallAt5MRRStaleAndPrivacy(t *testing.T) {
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

	const space = "eval-corpus"
	repoRoot := t.TempDir()
	// Create live repo files so freshness checks mark active notes fresh and deleted files stale.
	writeRepoFile := func(rel, content string) {
		full := filepath.Join(repoRoot, filepath.FromSlash(rel))
		if mkErr := os.MkdirAll(filepath.Dir(full), 0o750); mkErr != nil {
			t.Fatalf("mkdir %s: %v", rel, mkErr)
		}
		if wErr := os.WriteFile(full, []byte(content), 0o600); wErr != nil {
			t.Fatalf("write %s: %v", rel, wErr)
		}
	}
	writeRepoFile("internal/payments/webhook.go", "package payments\nfunc HandleWebhook() {}\n")
	writeRepoFile("internal/storage/wal.go", "package storage\nfunc ConfigureWALPragma() {}\n")
	writeRepoFile("internal/auth/jwt.go", "package auth\nfunc VerifySessionCookie() {}\n")
	writeRepoFile("internal/server/cors.go", "package server\nfunc CheckLoopbackHostHeader() {}\n")
	writeRepoFile("internal/shellcanon/ast.go", "package shellcanon\nfunc AnalyzeShellCommand() {}\n")

	notes := []struct {
		seq   int64
		level int
		path  string
		body  string
	}{
		{1, 25, "memory/stripe.md", "Deduplicated Stripe `event.id` in `HandleWebhook` (`internal/payments/webhook.go`) using an atomic idempotency key before capture."},
		{2, 25, "memory/wal.md", "Added `_txlock=immediate` in `ConfigureWALPragma` (`internal/storage/wal.go`) to stop multi-process SQLite WAL write deadlocks and SQLITE_BUSY errors."},
		{3, 25, "memory/jwt.md", "Fixed clock-skew expiry check in `VerifySessionCookie` (`internal/auth/jwt.go`) when validating rotating JWT cookies."},
		{4, 25, "memory/cors.md", "Blocked DNS-rebinding attacks in `CheckLoopbackHostHeader` (`internal/server/cors.go`) by rejecting non-loopback Host headers with HTTP 403."},
		{5, 25, "memory/shell.md", "Canonicalized `git push -f` and `+main` refs in `AnalyzeShellCommand` (`internal/shellcanon/ast.go`) using pure-Go POSIX shell AST parsing."},
		{6, 25, "memory/ci.md", "Configured GitHub Actions Go module cache in `.github/workflows/ci.yml` to reduce CI latency by 40 seconds."},
		{7, 25, "memory/contrast.md", "Adjusted dark-mode button contrast in `web/Navbar.tsx` using high-contrast CSS variables."},
		{8, 25, "memory/backoff.md", "Implemented exponential jitter backoff in `internal/notify/smtp.go` (`SendEmail`) for HTTP 429 rate limits."},
		{9, 25, "memory/tz.md", "Fixed UTC timezone truncation in `internal/reports/csv.go` (`FormatReportRow`) for monthly billing exports."},
		{10, 25, "memory/windows.md", "Normalized Windows backslashes in `internal/sync/path.go` (`NormalizeRelPath`) for cross-platform archive parity."},
		{11, 25, "memory/yaml.md", "Fixed nil pointer panic in `internal/frontmatter/parse.go` on empty YAML header blocks."},
		{12, 25, "memory/gzip.md", "Added gzip precompression budget checks in `site/build.mjs` keeping WASM assets under budget."},
		{13, 25, "memory/docker.md", "Documented local Redis Compose port mapping and healthcheck retries in `docs/dev.md`."},
		{14, 25, "memory/flags.md", "Removed deprecated feature flags from `internal/config/flags.go` (`LegacyUIEnabled`)."},
		{15, 25, "memory/prom.md", "Added Prometheus latency histogram buckets for `/v1/health` and `/readyz` endpoints."},
		{16, 25, "memory/deleted_old.md", "Legacy webhook retry handler in `internal/payments/legacy_retry_deleted.go` (`OldRetryWebhook`) that no longer exists."},
		{17, 80, "memory/vault_secret.md", "Private [!LOCK] payroll master token and Stripe live secret key rotation notes in `HandleWebhook`."},
	}
	for _, n := range notes {
		if idxErr := idx.IndexFragment(ctx, space, n.seq, n.level, n.path, n.body); idxErr != nil {
			t.Fatalf("IndexFragment(%d): %v", n.seq, idxErr)
		}
	}

	evalCases := []struct {
		name        string
		query       string
		activeFiles []string
		wantSeq     int64
		forbidSeq   int64
		staleSeq    int64
	}{
		{"zero_keyword_double_billing", "Why are customers getting billed twice?", nil, 1, 17, 16},
		{"exact_symbol_webhook", "regression inside HandleWebhook", nil, 1, 17, 0},
		{"module_cochange_payments", "any known issue here", []string{"internal/payments/refund.go"}, 1, 17, 0},
		{"paraphrase_db_freeze", "app hangs when two processes write at once", nil, 2, 17, 0},
		{"exact_symbol_wal", "ConfigureWALPragma timeout", nil, 2, 17, 0},
		{"anti_hijack_jwt_during_payments", "JWT cookie expiry clock skew", []string{"internal/payments/refund.go"}, 3, 17, 0},
		{"exact_symbol_jwt", "VerifySessionCookie validation", nil, 3, 17, 0},
		{"dns_rebinding_403", "evil host header DNS rebinding loopback", nil, 4, 17, 0},
		{"shell_force_push_ast", "git push -f bypass AST parser", nil, 5, 17, 0},
		{"ci_cache_speed", "shave seconds off GitHub Actions Go cache", nil, 6, 17, 0},
		{"smtp_retry_429", "email 429 exponential jitter backoff", nil, 8, 17, 0},
		{"utc_csv_truncation", "monthly billing CSV timezone truncation", nil, 9, 17, 0},
		{"windows_backslash_path", "NormalizeRelPath Windows backslashes", nil, 10, 17, 0},
		{"empty_frontmatter_panic", "nil pointer empty YAML frontmatter", nil, 11, 17, 0},
		{"wasm_gzip_budget", "gzip precompression budget WASM", nil, 12, 17, 0},
	}

	var hitsAt1, hitsAt5, privacyLeaks, staleRankedTop int
	var sumRR float64
	for _, tc := range evalCases {
		res, sErr := idx.SearchHybridRRF(ctx, HybridQuery{
			Query:       tc.query,
			Shard:       space,
			ActiveFiles: tc.activeFiles,
			CWD:         repoRoot,
			Limit:       5,
		})
		if sErr != nil {
			t.Fatalf("%s: SearchHybridRRF: %v", tc.name, sErr)
		}
		rank := 0
		for i, h := range res {
			if tc.forbidSeq > 0 && h.Seq == tc.forbidSeq {
				privacyLeaks++
				t.Errorf("FAIL [privacy] %s: leaked Level-80 Seq %d at rank %d", tc.name, h.Seq, i+1)
			}
			if tc.staleSeq > 0 && i == 0 && h.Seq == tc.staleSeq {
				staleRankedTop++
				t.Errorf("FAIL [stale] %s: stale deleted-file Seq %d ranked #1", tc.name, h.Seq)
			}
			if rank == 0 && h.Seq == tc.wantSeq {
				rank = i + 1
			}
		}
		if rank == 1 {
			hitsAt1++
		}
		if rank > 0 && rank <= 5 {
			hitsAt5++
			sumRR += 1.0 / float64(rank)
		} else {
			t.Errorf("MISS %s: want Seq %d in top-5, got %+v", tc.name, tc.wantSeq, res)
		}
	}

	n := float64(len(evalCases))
	r1 := float64(hitsAt1) / n
	r5 := float64(hitsAt5) / n
	mrr := sumRR / n
	t.Logf("RETRIEVAL_EVAL [pass-all gates]: queries=%d Recall@1=%.3f Recall@5=%.3f MRR=%.3f privacyLeaks=%d staleTop1=%d",
		len(evalCases), r1, r5, mrr, privacyLeaks, staleRankedTop)

	if privacyLeaks > 0 {
		t.Fatalf("privacy gate failed: %d Level-80 leaks", privacyLeaks)
	}
	if staleRankedTop > 0 {
		t.Fatalf("stale demotion gate failed: %d stale #1 hits", staleRankedTop)
	}
	if r5 < 0.90 {
		t.Fatalf("Recall@5 gate failed: %.3f < 0.900", r5)
	}
	if mrr < 0.80 {
		t.Fatalf("MRR gate failed: %.3f < 0.800", mrr)
	}
}

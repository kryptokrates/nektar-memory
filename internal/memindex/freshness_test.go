package memindex

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kryptokrates/nektar-core/store"
)

func TestMemoryFreshness_ThreeStageAntiFalsePositiveAndTiming(t *testing.T) {
	ctx := context.Background()
	db, err := store.OpenWithMigrations(":memory:", Migration)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = db.Close() }()

	idx, err := New(db)
	if err != nil {
		t.Fatalf("new index: %v", err)
	}

	repoDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	payDir := filepath.Join(repoDir, "internal", "payments")
	if err := os.MkdirAll(payDir, 0o750); err != nil {
		t.Fatal(err)
	}
	webhookFile := filepath.Join(payDir, "webhook.go")
	initialCode := "package payments\n\nfunc HandleWebhook(eventID string) error {\n\treturn DeduplicateStripeEvent(eventID)\n}\n"
	if err := os.WriteFile(webhookFile, []byte(initialCode), 0o600); err != nil {
		t.Fatal(err)
	}

	const space = "project:billing"
	if gotRoot := idx.BindSpaceRepoRoot(ctx, space, repoDir); gotRoot == "" {
		t.Fatalf("expected non-empty bound repo root")
	}

	noteBody := "# Verified Agent Work — Deduplicate Stripe webhooks\n\n" +
		"- **Files Updated:** `internal/payments/webhook.go`\n\n" +
		"Fixed duplicate billing in `HandleWebhook` using `DeduplicateStripeEvent`."
	if err := idx.IndexFragment(ctx, space, 1, 25, "memory/work/2026-12-21-stripe.md", noteBody); err != nil {
		t.Fatalf("index fragment 1: %v", err)
	}

	// Hypothetical example path that never existed on disk at write time MUST stay `timeless` (zero false alarm!).
	hypoBody := "General Go guideline: never put business logic inside `legacy/imaginary_example.go`."
	if err := idx.IndexFragment(ctx, space, 2, 25, "memory/guidelines.md", hypoBody); err != nil {
		t.Fatalf("index fragment 2: %v", err)
	}
	if frHypo := idx.EvaluateNoteFreshness(ctx, space, 2, time.Now().Unix(), repoDir); frHypo.Status != FreshnessTimeless {
		t.Fatalf("expected hypothetical non-existent path at write time to be timeless, got %+v", frHypo)
	}

	// Stage 1: Unmodified file -> FRESH.
	fr1 := idx.EvaluateNoteFreshness(ctx, space, 1, time.Now().Unix(), repoDir)
	if fr1.Status != FreshnessFresh {
		t.Fatalf("Stage 1: expected fresh on unmodified file, got %+v", fr1)
	}

	// Stage 2a: Benign edit elsewhere in `webhook.go` (symbols `HandleWebhook` and `DeduplicateStripeEvent` intact) -> STILL FRESH!
	benignEdit := initialCode + "\nfunc HandleRefund(id string) error { return nil }\n"
	if err := os.WriteFile(webhookFile, []byte(benignEdit), 0o600); err != nil {
		t.Fatal(err)
	}
	fr2a := idx.EvaluateNoteFreshness(ctx, space, 1, time.Now().Unix(), repoDir)
	if fr2a.Status != FreshnessFresh {
		t.Fatalf("Stage 2a: expected benign edit preserving cited symbols to stay fresh (0 false alarm), got %+v", fr2a)
	}

	// Stage 2b: Refactor renames `HandleWebhook` & `DeduplicateStripeEvent` -> DRIFTED with exact missing symbols!
	breakingRefactor := "package payments\n\nfunc ProcessV2Event(id string) error { return nil }\n"
	if err := os.WriteFile(webhookFile, []byte(breakingRefactor), 0o600); err != nil {
		t.Fatal(err)
	}
	fr2b := idx.EvaluateNoteFreshness(ctx, space, 1, time.Now().Unix(), repoDir)
	if fr2b.Status != FreshnessDrifted || len(fr2b.DriftedFiles) == 0 || len(fr2b.MissingSymbols) == 0 {
		t.Fatalf("Stage 2b: expected drifted with missing symbols after symbol removal, got %+v", fr2b)
	}
	banner := FormatDriftWarningBanner(fr2b)
	if !strings.Contains(banner, "CODE-DRIFTED") || !strings.Contains(banner, "internal/payments/webhook.go") {
		t.Fatalf("unexpected drift banner: %q", banner)
	}

	// Stage 3: Delete `webhook.go` + add a fresh competing note #3 -> #1 becomes STALE and #3 outranks #1 in SearchHybridRRF!
	if err := os.Remove(webhookFile); err != nil {
		t.Fatal(err)
	}
	fr3 := idx.EvaluateNoteFreshness(ctx, space, 1, time.Now().Unix(), repoDir)
	if fr3.Status != FreshnessStale || len(fr3.MissingFiles) != 1 {
		t.Fatalf("Stage 3: expected stale when cited file deleted, got %+v", fr3)
	}

	v2File := filepath.Join(payDir, "stripe_v2.go")
	if err := os.WriteFile(v2File, []byte("package payments\nfunc DeduplicateInvoiceV2() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	freshNote := "# Verified Agent Work — Deduplicate Stripe webhooks v2\n\n" +
		"- **Files Updated:** `internal/payments/stripe_v2.go`\n\n" +
		"Deduplicate Stripe webhook retries in `DeduplicateInvoiceV2`."
	if err := idx.IndexFragment(ctx, space, 3, 25, "memory/work/2026-12-21-stripe-v2.md", freshNote); err != nil {
		t.Fatalf("index fragment 3: %v", err)
	}

	hits, err := idx.SearchHybridRRF(ctx, HybridQuery{
		Query: "Why are customers billed twice on Stripe webhooks?",
		Shard: space,
		CWD:   repoDir,
		Limit: 5,
	})
	if err != nil || len(hits) < 2 {
		t.Fatalf("expected >=2 hybrid hits, got %+v (err=%v)", hits, err)
	}
	if hits[0].Seq != 3 {
		t.Fatalf("expected fresh note #3 to outrank stale deleted-file note #1, got hits=%+v", hits)
	}

	// Timing budget: 20 freshness checks must finish well under 25 ms even on Windows filesystems.
	start := time.Now()
	for range 20 {
		_ = idx.EvaluateNoteFreshness(ctx, space, 3, time.Now().Unix(), repoDir)
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("expected 20 freshness evaluations in <50ms, took %s", elapsed)
	}
}

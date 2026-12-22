package memindex

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kryptokrates/nektar-core/store"
)

func TestEvaluateNoteFreshnessExplicitBasis(t *testing.T) {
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
	authDir := filepath.Join(repoDir, "internal", "auth")
	if err := os.MkdirAll(authDir, 0o750); err != nil {
		t.Fatal(err)
	}
	codePath := filepath.Join(authDir, "auth.go")
	if err := os.WriteFile(codePath, []byte("package auth\n\nfunc VerifyToken() bool { return true }\n"), 0o600); err != nil {
		t.Fatalf("write auth.go: %v", err)
	}

	if gotRoot := idx.BindSpaceRepoRoot(ctx, "demo", repoDir); gotRoot == "" {
		t.Fatalf("expected bound repo root")
	}
	if err := idx.IndexFragment(ctx, "demo", 1, 25, "memory/auth.md", "Fixed `VerifyToken` in `internal/auth/auth.go` to check expiration."); err != nil {
		t.Fatalf("index fragment: %v", err)
	}
	now := time.Now().Unix()

	// 1. Unchanged file -> exact_file_hash.
	f1 := idx.EvaluateNoteFreshness(ctx, "demo", 1, now, repoDir)
	if f1.Status != FreshnessFresh || f1.FreshnessBasis != "exact_file_hash" {
		t.Fatalf("expected fresh + exact_file_hash, got %+v", f1)
	}

	// 2. File modified while cited symbol VerifyToken remains -> fresh + symbol_match_file_changed.
	if err := os.WriteFile(codePath, []byte("package auth\n\n// updated comment\nfunc VerifyToken() bool { return false }\n"), 0o600); err != nil {
		t.Fatalf("rewrite auth.go: %v", err)
	}
	f2 := idx.EvaluateNoteFreshness(ctx, "demo", 1, now, repoDir)
	if f2.Status != FreshnessFresh || f2.FreshnessBasis != "symbol_match_file_changed" {
		t.Fatalf("expected fresh + symbol_match_file_changed, got %+v", f2)
	}

	// 3. Cited symbol removed -> drifted + drifted basis.
	if err := os.WriteFile(codePath, []byte("package auth\n\nfunc CheckSession() bool { return true }\n"), 0o600); err != nil {
		t.Fatalf("rewrite auth.go 2: %v", err)
	}
	f3 := idx.EvaluateNoteFreshness(ctx, "demo", 1, now, repoDir)
	if f3.Status != FreshnessDrifted || f3.FreshnessBasis != "drifted" {
		t.Fatalf("expected drifted + drifted basis, got %+v", f3)
	}
}

package memindex

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStripInlineLockedCalloutsAllSyntaxesAndFences(t *testing.T) {
	in := strings.Join([]string{
		"Intro text",
		"> [!LOCK]",
		"> callout-secret-111",
		"<!-- nektar:lock -->",
		"html-secret-222",
		"<!-- /nektar:lock -->",
		"[LOCK]",
		"bracket-secret-333",
		"[/LOCK]",
		"> [!ONLY_ME]",
		"> underscore-secret-444",
		"```md",
		"> [!LOCK]",
		"> code-example-kept-555",
		"```",
		"After text",
	}, "\n")
	out := stripInlineLockedCallouts(in)
	for _, secret := range []string{"callout-secret-111", "html-secret-222", "bracket-secret-333", "underscore-secret-444"} {
		if strings.Contains(out, secret) {
			t.Fatalf("expected %q stripped from index text, got:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, "code-example-kept-555") || !strings.Contains(out, "Intro text") || !strings.Contains(out, "After text") {
		t.Fatalf("expected public text & fenced code block preserved, got:\n%s", out)
	}
}

func TestFindMissingSymbolsUsesWordBoundaries(t *testing.T) {
	corpus := []byte("func authenticateuser() {} // author comment")
	missing := findMissingSymbols(corpus, []string{"auth"})
	if len(missing) != 1 || missing[0] != "auth" {
		t.Fatalf("expected substring 'auth' NOT to match 'authenticateUser'/'author', got missing=%v", missing)
	}
	present := findMissingSymbols(corpus, []string{"authenticateuser"})
	if len(present) != 0 {
		t.Fatalf("expected exact identifier match to succeed, got missing=%v", present)
	}
}

func TestFreshnessOversized2MiBFileAndTraversalGuard(t *testing.T) {
	repo := t.TempDir()
	outside := filepath.Join(filepath.Dir(repo), "outside-secret.go")
	_ = os.WriteFile(outside, []byte("package outside\n"), 0o600)
	defer os.Remove(outside)

	// 1. Path traversal outside repoRoot MUST be rejected by safeResolveRepoFile.
	if _, _, ok := safeResolveRepoFile(repo, "../outside-secret.go"); ok {
		t.Fatal("expected ../ path traversal rejected by safeResolveRepoFile")
	}

	// 2. File growing past maxFreshnessFileLen (2 MiB) MUST NOT fail open to Timeless when previously anchored.
	target := filepath.Join(repo, "big.go")
	initial := []byte("package big\nfunc HandleBig() {}\n")
	if err := os.WriteFile(target, initial, 0o600); err != nil {
		t.Fatal(err)
	}
	origSHA := computeRepoFileSHA256(repo, "big.go")
	if origSHA == "" {
		t.Fatal("expected initial <2MiB SHA-256 computed")
	}
	oversized := bytes.Repeat([]byte("a"), maxFreshnessFileLen+128)
	if err := os.WriteFile(target, oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if sha := computeRepoFileSHA256(repo, "big.go"); sha != "" {
		t.Fatalf("expected >2MiB file skipped by computeRepoFileSHA256, got %q", sha)
	}
	scan := scanRepoFileAnchors(repo, []storedAnchorRow{{key: "big.go", fileSHA256: origSHA, recordedUnix: 100}}, 100)
	if len(scan.modifiedFiles) != 1 || scan.modifiedFiles[0] != "big.go" {
		t.Fatalf("expected >2MiB anchored file flagged in modifiedFiles (drifted), got %+v", scan)
	}
}

package gitremote

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-memory/internal/doors"
)

func TestPushGuard_BlocksPublicGitHubRepo_AllowsPrivate_AndScansLogBlobsOnDualRemote(t *testing.T) {
	ctx := context.Background()

	// Mock GitHub `/repos/<owner>/<repo>` API server.
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/alice/public-brain":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"full_name":"alice/public-brain","private":false}`))
		case "/repos/alice/private-brain":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"full_name":"alice/private-brain","private":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
		}
	}))
	defer ghSrv.Close()
	t.Setenv("NEKTAR_GITHUB_API_BASE", ghSrv.URL)

	repoDir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := SafeGitCommand(ctx, repoDir, args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}

	// Verify SafeGitCommand strips ANTHROPIC_API_KEY and injects core.hooksPath quarantine.
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-should-be-stripped-from-git-env")
	probeCmd := SafeGitCommand(ctx, repoDir, "version")
	for _, kv := range probeCmd.Env {
		if strings.HasPrefix(kv, "ANTHROPIC_") {
			t.Fatalf("SafeGitCommand leaked ANTHROPIC_ env var: %s", kv)
		}
	}

	runGit("init", "-b", "main")
	runGit("config", "user.email", "alice@nektar.local")
	runGit("config", "user.name", "Alice")

	for _, sub := range []string{"memory", "log"} {
		if err := os.MkdirAll(filepath.Join(repoDir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(repoDir, "BRAIN.md"), []byte("# Brain\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "memory", "notes.md"), []byte("Clean architectural note.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "log", "2026-12-14.md"), []byte("## 12:00\nClean prompt.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "-A")
	runGit("commit", "-m", "initial clean brain")

	// 1. nektar:// remote is always Private & allowed!
	visNektar, err := CheckRemoteVisibility(ctx, ghSrv.Client(), repoDir, "nektar", "nektar://my-brain")
	if err != nil || !visNektar.Allowed || visNektar.Visibility != VisibilityPrivate {
		t.Fatalf("expected nektar:// remote allowed, got vis=%+v err=%v", visNektar, err)
	}

	// 2. PUBLIC GitHub repo MUST be hard-blocked — even if `nektar.allowPush.origin=true` is set!
	runGit("config", "--bool", "nektar.allowPush.origin", "true")
	_, pubErr := PrePushCheckRepo(ctx, ghSrv.Client(), repoDir, "origin", "https://github.com/alice/public-brain.git", nil)
	if !errors.Is(pubErr, ErrPublicRemoteBlocked) {
		t.Fatalf("expected ErrPublicRemoteBlocked on public GitHub repo even with allowPush=true, got: %v", pubErr)
	}
	runGit("config", "--unset", "nektar.allowPush.origin")

	// 3. Unknown / 404 GitHub repo without token fails closed until `nektar.allowPush.backup=true` is explicitly set.
	_, unkErr := PrePushCheckRepo(ctx, ghSrv.Client(), repoDir, "backup", "https://github.com/alice/unverified-repo.git", nil)
	if !errors.Is(unkErr, ErrUnknownRemoteVisibility) {
		t.Fatalf("expected ErrUnknownRemoteVisibility on 404 unverified repo, got: %v", unkErr)
	}

	// 4. Confirmed PRIVATE GitHub repo with clean files succeeds!
	cleanRep, err := PrePushCheckRepo(ctx, ghSrv.Client(), repoDir, "origin", "git@github.com:alice/private-brain.git", nil)
	if err != nil || !cleanRep.OK || cleanRep.LogsScanned != 1 {
		t.Fatalf("expected clean private push to pass with LogsScanned=1, got rep=%+v err=%v", cleanRep, err)
	}

	// 5. Fix #3 (Dual-Remote `log/**` Secret Leak Guard): Commit an unmasked API key inside `log/2026-12-14.md`
	// -> PrePushCheckRepo against PRIVATE GitHub origin MUST block fail-closed with ErrPlaintextSecretRefused!
	leakedLog := "## 12:05\nUser pasted sk-ant-api03-leakedInOwnerLogFile0123456789abcdef\n"
	if err := os.WriteFile(filepath.Join(repoDir, "log", "2026-12-14.md"), []byte(leakedLog), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "-A")
	runGit("commit", "-m", "log turn with accidental key")

	_, leakErr := PrePushCheckRepo(ctx, ghSrv.Client(), repoDir, "origin", "git@github.com:alice/private-brain.git", nil)
	if !errors.Is(leakErr, doors.ErrPlaintextSecretRefused) {
		t.Fatalf("expected ErrPlaintextSecretRefused when log/2026-12-14.md contains raw key on GitHub push, got: %v", leakErr)
	}
}

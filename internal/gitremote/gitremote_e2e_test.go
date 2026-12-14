package gitremote

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/ilang"
	"github.com/kryptokrates/nektar-memory/internal/mdsync"
	"github.com/kryptokrates/nektar-memory/internal/service"
	"net/http"
	"net/http/httptest"
)

func TestParseRemoteURL(t *testing.T) {
	t1, err := ParseRemoteURL("nektar://my-brain")
	if err != nil || t1.Space != "my-brain" || t1.HubURL != "" {
		t.Fatalf("nektar://my-brain -> %+v err=%v", t1, err)
	}
	t2, err := ParseRemoteURL("nektar://hub.nektar.run/my-brain")
	if err != nil || t2.Space != "my-brain" || t2.HubURL != "https://hub.nektar.run" {
		t.Fatalf("nektar://hub/space -> %+v err=%v", t2, err)
	}
	t3, err := ParseRemoteURL("nektar+http://127.0.0.1:18420/my-brain")
	if err != nil || t3.Space != "my-brain" || t3.HubURL != "http://127.0.0.1:18420" {
		t.Fatalf("nektar+http -> %+v err=%v", t3, err)
	}
}

func TestRealGitPushAndClone_MemForeverNoHooks_FailClosedLedgerEnv(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not on PATH")
	}
	ctx := context.Background()
	tmp := t.TempDir()

	// 1. Build real git-remote-nektar binary from ../../cmd/nektar-memory (testing argv0 dispatch!).
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	helperBin := filepath.Join(binDir, "git-remote-nektar"+ext)
	buildCmd := exec.CommandContext(ctx, "go", "build", "-o", helperBin, "../../cmd/nektar-memory")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build git-remote-nektar: %v\n%s", err, string(out))
	}

	dataDir := filepath.Join(tmp, "nektar-memory-data")
	noHooksDir := filepath.Join(tmp, "no-hooks")
	if err := os.MkdirAll(noHooksDir, 0o755); err != nil {
		t.Fatal(err)
	}

	gitEnv := append(os.Environ(),
		"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"NEKTAR_MEMORY_DATA_DIR="+dataDir,
		"NEKTAR_NETWORK=memory",
		"GIT_AUTHOR_NAME=Alice",
		"GIT_AUTHOR_EMAIL=alice@example.com",
		"GIT_COMMITTER_NAME=Alice",
		"GIT_COMMITTER_EMAIL=alice@example.com",
	)
	runGit := func(dir string, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		cmd.Env = gitEnv
		b, err := cmd.CombinedOutput()
		return string(b), err
	}

	// 2. Initialize a Mem-Forever compatible Git repo with an unsafe env/ledger.env first.
	repoDir := filepath.Join(tmp, "brain-repo")
	if _, err := mdsync.InitBrainDir(repoDir, mdsync.BrainInitOptions{
		OwnerName: "Alice",
		AgentName: "Hermes",
		Project:   "my-brain",
		Date:      "2026-12-14",
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "env"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "env", "ledger.env"), []byte("STRIPE_DOOR=sk_live_secret_do_not_push\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "memory", "playbook.md"), []byte(
		"# Spend Playbook\n\nAlways verify BRC-181 limits.\n\n> [!LOCK]\n> PRIVATE_VAULT_HINT=alpha-secret-991\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "log", "2026-12-14.md"), []byte("owner: keep treasury vault at 1000 sats\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	handoffMD := "# Current Handoff\n\n" + ilang.FormatProgressBlock(ilang.ProgressEntry{
		Date:       "2026-12-14",
		Done:       "Built git-remote-nektar",
		Next:       "Test real git push with no-hooks",
		Unverified: "none",
	}) + "\n"
	if err := os.WriteFile(filepath.Join(repoDir, "handoff", "CURRENT.md"), []byte(handoffMD), 0o600); err != nil {
		t.Fatal(err)
	}

	if out, err := runGit(repoDir, "init", "-b", "main"); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	if out, err := runGit(repoDir, "remote", "add", "nektar", "nektar://my-brain"); err != nil {
		t.Fatalf("git remote add: %v\n%s", err, out)
	}
	if out, err := runGit(repoDir, "add", "-A"); err != nil {
		t.Fatalf("git add: %v\n%s", err, out)
	}
	if out, err := runGit(repoDir, "-c", "core.hooksPath="+noHooksDir, "commit", "-m", "initial with unsafe ledger.env"); err != nil {
		t.Fatalf("git commit #1: %v\n%s", err, out)
	}

	// 3. REAL `git -c core.hooksPath=<empty> push nektar main` MUST FAIL CLOSED on env/ledger.env!
	outFail, errFail := runGit(repoDir, "-c", "core.hooksPath="+noHooksDir, "push", "nektar", "main")
	if errFail == nil {
		t.Fatalf("CRITICAL: expected push carrying env/ledger.env to fail closed, but it succeeded:\n%s", outFail)
	}
	if !strings.Contains(outFail, "nektar-memory doors import") {
		t.Fatalf("expected doors import upgrade hint in fail-closed push output, got:\n%s", outFail)
	}

	// 4. Remove plaintext env/ledger.env from history (amend clean commit) and push with core.hooksPath=no-hooks!
	if out, err := runGit(repoDir, "rm", "-f", "env/ledger.env"); err != nil {
		t.Fatalf("git rm ledger.env: %v\n%s", err, out)
	}
	if out, err := runGit(repoDir, "-c", "core.hooksPath="+noHooksDir, "commit", "--amend", "-m", "clean brain without plaintext ledger.env"); err != nil {
		t.Fatalf("git commit amend: %v\n%s", err, out)
	}
	outPush, errPush := runGit(repoDir, "-c", "core.hooksPath="+noHooksDir, "push", "nektar", "main")
	if errPush != nil {
		t.Fatalf("real git push nektar main failed: %v\n%s", errPush, outPush)
	}
	if !strings.Contains(outPush, "1 [!LOCK] L80") || !strings.Contains(outPush, "1 blogs L80") || !strings.Contains(outPush, "handoff receipt: nektarr1.") {
		t.Fatalf("expected RFC-007 mapping telemetry on push stderr, got:\n%s", outPush)
	}

	// Verify blogs batch was persisted in SQLite!
	db, err := store.Open(filepath.Join(dataDir, "nektar-memory.sqlite"))
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer func() { _ = db.Close() }()
	streamKey := "blogs_batch:" + bstack.NormalizeBlogsStream("nektar_my-brain") + ":1"
	if rawBatch, ok, _ := db.GetKV(streamKey); !ok || !strings.Contains(rawBatch, "intervalRoot") {
		t.Fatalf("expected persisted RFC 6962 blogs batch #1 in sqlite (%s), got ok=%v raw=%s", streamKey, ok, rawBatch)
	}

	// 5. REAL `git clone nektar://my-brain <cloneDir>` -> restores readable brain with ZERO L80 leakage!
	cloneDir := filepath.Join(tmp, "cloned-brain")
	outClone, errClone := runGit(tmp, "-c", "core.hooksPath="+noHooksDir, "clone", "nektar://my-brain", cloneDir)
	if errClone != nil {
		t.Fatalf("real git clone nektar://my-brain failed: %v\n%s", errClone, outClone)
	}
	clonedPlaybook, err := os.ReadFile(filepath.Join(cloneDir, "memory", "playbook.md"))
	if err != nil {
		t.Fatalf("expected cloned memory/playbook.md: %v", err)
	}
	if strings.Contains(string(clonedPlaybook), "PRIVATE_VAULT_HINT") || !strings.Contains(string(clonedPlaybook), "[!LOCKED]") {
		t.Fatalf("expected cloned playbook to have [!LOCKED] stub and ZERO plaintext secret, got:\n%s", string(clonedPlaybook))
	}
	if _, err := os.Stat(filepath.Join(cloneDir, "log", "2026-12-14.md")); err == nil {
		t.Fatal("CRITICAL: Locked L80 verbatim owner log leaked into cloned Git working tree!")
	}
	clonedHandoff, err := os.ReadFile(filepath.Join(cloneDir, "handoff", "CURRENT.md"))
	if err != nil || !strings.Contains(string(clonedHandoff), "Built git-remote-nektar") {
		t.Fatalf("expected cloned handoff/CURRENT.md, got err=%v content=%s", err, string(clonedHandoff))
	}
}

func TestIngestPushedTree_HubReplicationUsesNativeBRC178Chirp(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// Spin up a real LightBSV ChirpHost (serving POST /.well-known/auth + /chirp/v1/uploads/*).
	var chirpHost *bstack.ChirpHost
	mux := http.NewServeMux()
	ts := httptest.NewServer(mux)
	defer ts.Close()
	var err error
	chirpHost, err = bstack.NewChirpHost(ctx, filepath.Join(tmp, "hub-chirp"), ts.URL, nil)
	if err != nil {
		t.Fatalf("NewChirpHost: %v", err)
	}
	chirpHost.RegisterRoutes(mux)

	app, err := service.Open(ctx, service.Config{
		DataDir:  filepath.Join(tmp, "mem"),
		Network:  "memory",
		InMemory: true,
	})
	if err != nil {
		t.Fatalf("service.Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	target := &RemoteTarget{
		Space:  "chirp-brain",
		HubURL: ts.URL,
	}
	rep, err := IngestPushedTree(ctx, app, target, "main", "sync over native chirp", map[string][]byte{
		"memory/note.md": []byte("# CHIRP Sync\n\nVerified native LightBSV upload.\n"),
	}, nil)
	if err != nil {
		t.Fatalf("IngestPushedTree over CHIRP failed: %v", err)
	}
	if !rep.HubSynced || len(rep.ChirpRootHex) != 64 {
		t.Fatalf("expected HubSynced=true and 64-hex ChirpRootHex, got %+v", rep)
	}
}

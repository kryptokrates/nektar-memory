package gitremote

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/ilang"
	"github.com/kryptokrates/nektar-memory/internal/mdsync"
	"github.com/kryptokrates/nektar-memory/internal/service"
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
	root := strings.Repeat("ab", 32)
	t4, err := ParseRemoteURL("nektar://overlay2.nektar.run/my-brain@" + root)
	if err != nil || t4.Space != "my-brain" || t4.HubURL != "https://overlay2.nektar.run" || t4.ChirpRootHex != root {
		t.Fatalf("nektar://hub/space@root -> %+v err=%v", t4, err)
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
	if !strings.Contains(outPush, "1 [!LOCK] Locked Vault") || !strings.Contains(outPush, "1 logs Locked Vault") || !strings.Contains(outPush, "handoff receipt: nektarr1.") {
		t.Fatalf("expected RFC-007 mapping telemetry on push stderr, got:\n%s", outPush)
	}

	// Verify blogs batch was committed as an immutable Locked Vault fragment in __logs__ (zero mutable KV blobs!).
	db, err := store.Open(filepath.Join(dataDir, "nektar-memory.sqlite"))
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer func() { _ = db.Close() }()
	streamName := bstack.NormalizeBlogsStream("nektar_my-brain")
	if _, legacyOK, _ := db.GetKV("blogs_batch:" + streamName + ":1"); legacyOK {
		t.Fatal("legacy mutable blogs_batch KV entry must not be written")
	}
	if _, legacyOK, _ := db.GetKV("blogs_stream:" + streamName); legacyOK {
		t.Fatal("legacy mutable blogs_stream KV entry must not be written")
	}
	logFrags, err := db.ListFragments("__access__")
	if err != nil || len(logFrags) == 0 {
		t.Fatalf("expected committed RFC 6962 blogs fragment in __access__, got %d (err=%v)", len(logFrags), err)
	}
	foundBatch := false
	for _, f := range logFrags {
		if f.Level == 80 && f.Class == "blogs-batch" && strings.Contains(string(f.Data), streamName) && strings.Contains(string(f.Data), "intervalRoot") {
			foundBatch = true
			break
		}
	}
	if !foundBatch {
		t.Fatalf("expected Level-80 blogs-batch fragment for %q with intervalRoot in __access__", streamName)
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

func TestRealGitPushAndClone_CrossHubDiscoveryAndChirp(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not on PATH")
	}
	ctx := context.Background()
	tmp := t.TempDir()

	// Spin up TWO independent Hubs (hub1 + hub2):
	// hub1 accepts Alice's CHIRP upload & signed KindLawBookRelease /submit and gossips the carrier BEEF to hub2's /lookup!
	var gossipMu sync.Mutex
	var gossipedBEEFs [][]byte

	mux1 := http.NewServeMux()
	ts1 := httptest.NewServer(mux1)
	defer ts1.Close()
	chirp1, err := bstack.NewChirpHost(ctx, filepath.Join(tmp, "hub1-chirp"), ts1.URL, nil)
	if err != nil {
		t.Fatalf("NewChirpHost hub1: %v", err)
	}
	chirp1.RegisterRoutes(mux1)
	mux1.HandleFunc("/submit", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		gossipMu.Lock()
		gossipedBEEFs = append(gossipedBEEFs, raw)
		gossipMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"success"}`))
	})

	mux2 := http.NewServeMux()
	ts2 := httptest.NewServer(mux2)
	defer ts2.Close()
	chirp2, err := bstack.NewChirpHost(ctx, filepath.Join(tmp, "hub2-chirp"), ts2.URL, nil)
	if err != nil {
		t.Fatalf("NewChirpHost hub2: %v", err)
	}
	chirp2.RegisterRoutes(mux2)
	var lookupHits int
	mux2.HandleFunc("/lookup", func(w http.ResponseWriter, r *http.Request) {
		gossipMu.Lock()
		lookupHits++
		items := make([]map[string]any, 0, len(gossipedBEEFs))
		for _, b := range gossipedBEEFs {
			items = append(items, map[string]any{"beefBase64": base64.StdEncoding.EncodeToString(b)})
		}
		gossipMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "freeform", "result": items})
	})

	// Build git-remote-nektar+http binary (standard git argv0 dispatch for nektar+http://).
	binDir := filepath.Join(tmp, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	helperBin := filepath.Join(binDir, "git-remote-nektar+http"+ext)
	buildCmd := exec.CommandContext(ctx, "go", "build", "-o", helperBin, "../../cmd/nektar-memory")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build git-remote-nektar+http: %v\n%s", err, string(out))
	}

	// Alice initializes repo with [!LOCK] secret + L80 log/** and pushes to hub1!
	aliceRepo := filepath.Join(tmp, "alice-repo")
	_ = os.MkdirAll(filepath.Join(aliceRepo, "memory"), 0o755)
	_ = os.MkdirAll(filepath.Join(aliceRepo, "log"), 0o755)
	_ = os.WriteFile(filepath.Join(aliceRepo, "memory", "notes.md"), []byte("# Cross-Hub Truth\n\nShared line.\n\n> [!LOCK] ULTRA_PRIVATE_KEY\n"), 0o600)
	_ = os.WriteFile(filepath.Join(aliceRepo, "log", "turn.md"), []byte("Verbatim owner prompt secret\n"), 0o600)

	runGit := func(dir, dataDir string, extraEnv []string, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"NEKTAR_MEMORY_DATA_DIR="+dataDir,
			"NEKTAR_NETWORK=memory",
			"GIT_AUTHOR_NAME=Alice", "GIT_AUTHOR_EMAIL=alice@nektar.run",
			"GIT_COMMITTER_NAME=Alice", "GIT_COMMITTER_EMAIL=alice@nektar.run",
		)
		cmd.Env = append(cmd.Env, extraEnv...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	aliceData := filepath.Join(tmp, "alice-data")
	hub1Remote := strings.Replace(ts1.URL, "http://", "nektar+http://", 1) + "/crosshub-space"
	hub2Remote := strings.Replace(ts2.URL, "http://", "nektar+http://", 1) + "/crosshub-space"
	for _, args := range [][]string{
		{"init", "-b", "main"}, {"add", "."}, {"commit", "-m", "alice cross-hub push"},
		{"remote", "add", "nektar", hub1Remote},
	} {
		if out, err := runGit(aliceRepo, aliceData, nil, args...); err != nil {
			t.Fatalf("alice git %v: %v\n%s", args, err, out)
		}
	}
	pushOut, err := runGit(aliceRepo, aliceData, []string{"NEKTAR_HUB_URLS=" + ts1.URL + "," + ts2.URL}, "push", "nektar", "main")
	if err != nil {
		t.Fatalf("alice push to hub1 failed: %v\n%s", err, pushOut)
	}
	if !strings.Contains(pushOut, "[chirp: ") {
		t.Fatalf("expected [chirp: <64-hex>] in push output, got:\n%s", pushOut)
	}

	// Verify direct syncSpaceFromHub against hub2 into a clean in-memory App to assert exact error/state!
	bobCheckApp, err := service.Open(ctx, service.Config{DataDir: filepath.Join(tmp, "bob-check"), Network: "memory", InMemory: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bobCheckApp.Close() }()
	tgt2, _ := ParseRemoteURL(hub2Remote)
	if sErr := syncSpaceFromHub(ctx, bobCheckApp, tgt2); sErr != nil {
		t.Fatalf("direct syncSpaceFromHub failed: %v", sErr)
	}
	if brs := listSpaceBranches(ctx, bobCheckApp, tgt2.Space); len(brs) == 0 {
		heads, lErr := lookupRemoteSpaceHeads(ctx, hubHTTPClient(bobCheckApp), []string{ts2.URL}, tgt2.Space)
		t.Fatalf("syncSpaceFromHub imported 0 branches! heads=%+v lErr=%v", heads, lErr)
	}

	// Bob (FRESH EMPTY DATA DIR!) clones from hub2 WITHOUT @root -> discovers head via hub2 /lookup & fetches CHIRP!
	bobData := filepath.Join(tmp, "bob-data")
	bobRepo := filepath.Join(tmp, "bob-repo")
	cloneOut, err := runGit(tmp, bobData, nil, "clone", hub2Remote, bobRepo)
	if err != nil {
		t.Fatalf("bob cross-hub clone from hub2 failed: %v\n%s", err, cloneOut)
	}
	gotNotes, err := os.ReadFile(filepath.Join(bobRepo, "memory", "notes.md"))
	if err != nil {
		t.Fatalf("bob missing memory/notes.md after cross-hub clone: %v\npushOut=%s\ncloneOut=%s\ngossiped=%d lookupHits=%d", err, pushOut, cloneOut, len(gossipedBEEFs), lookupHits)
	}
	if !strings.Contains(string(gotNotes), "Shared line.") || strings.Contains(string(gotNotes), "ULTRA_PRIVATE_KEY") || !strings.Contains(string(gotNotes), "[!LOCKED]") {
		t.Fatalf("bob cloned notes.md failed redaction check:\n%s", string(gotNotes))
	}
	if _, err := os.Stat(filepath.Join(bobRepo, "log", "turn.md")); err == nil {
		t.Fatal("bob cross-hub clone leaked L80 log/turn.md!")
	}
}

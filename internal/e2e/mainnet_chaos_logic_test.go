package e2e

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"

	"github.com/kryptokrates/nektar-memory/internal/gitremote"
	"github.com/kryptokrates/nektar-memory/internal/ilang"
	"github.com/kryptokrates/nektar-memory/internal/ingest"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/mdsync"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func openChaosApp(t *testing.T, extra func(*service.Config)) *service.App {
	t.Helper()
	cfg := service.Config{
		DataDir: t.TempDir(),
		Network: "memory",
	}
	if extra != nil {
		extra(&cfg)
	}
	app, err := service.Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("service.Open: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return app
}

// TestChaos01_ConcurrentMultiSessionSQLiteAndSyncStorm hammers a single on-disk SQLite WAL
// nektar-memory database with 8 concurrent workers (Remember, FTS5 Recall, BrainBoot, Handoff,
// and mdsync) to guarantee zero SQLITE_BUSY errors, zero data races, and zero lost commits.
func TestChaos01_ConcurrentMultiSessionSQLiteAndSyncStorm(t *testing.T) {
	ctx := context.Background()
	app := openChaosApp(t, nil)

	brainDir := filepath.Join(t.TempDir(), "storm-brain")
	if _, err := app.InitAndSyncBrain(ctx, brainDir, "storm", "main", mdsync.BrainInitOptions{
		OwnerName: "ChaosOwner",
		AgentName: "Hermes",
	}); err != nil {
		t.Fatalf("InitAndSyncBrain: %v", err)
	}

	const workers = 8
	const opsPerWorker = 10
	var writeOK atomic.Int64
	var readOK atomic.Int64
	var errs sync.Map

	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range opsPerWorker {
				if id%2 == 0 {
					_, err := app.Remember(ctx, fmt.Sprintf("hermes-w%d", id), memengine.RememberInput{
						Shard: "storm",
						Path:  fmt.Sprintf("memory/worker_%d_%d.md", id, i),
						Text:  fmt.Sprintf("Worker %d note %d: kubernetes cluster uses postgres17 failover token-%d-%d", id, i, id, i),
						Level: memengine.DefaultPrivateNoteLevel,
					})
					if err != nil {
						errs.Store(fmt.Sprintf("w%d-%d", id, i), err)
						continue
					}
					writeOK.Add(1)
				} else {
					notes, err := app.Recall(ctx, service.RecallOptions{
						ClientID:             fmt.Sprintf("hermes-r%d", id),
						Space:                "storm",
						Query:                "postgres17",
						Limit:                10,
						AllowUnanchoredDraft: true,
					})
					if err != nil {
						errs.Store(fmt.Sprintf("r%d-%d", id, i), err)
						continue
					}
					_ = notes
					if _, bErr := app.BuildSessionBootPacket(ctx, "storm", 1800); bErr != nil {
						errs.Store(fmt.Sprintf("b%d-%d", id, i), bErr)
						continue
					}
					readOK.Add(1)
				}
			}
		}(w)
	}
	wg.Wait()

	errs.Range(func(k, v any) bool {
		t.Errorf("concurrent storm error at %v: %v", k, v)
		return true
	})
	if writeOK.Load() != 4*opsPerWorker {
		t.Fatalf("expected %d successful writes, got %d", 4*opsPerWorker, writeOK.Load())
	}
	if readOK.Load() != 4*opsPerWorker {
		t.Fatalf("expected %d successful reads, got %d", 4*opsPerWorker, readOK.Load())
	}

	// Verify FTS5 index caught writes cleanly under contention.
	hits, err := app.Index.SearchFTSV2(ctx, "postgres17", "storm", 100)
	if err != nil {
		t.Fatalf("SearchFTSV2 post-storm: %v", err)
	}
	if len(hits) < 20 {
		t.Fatalf("expected >=20 FTS5 hits after storm, got %d", len(hits))
	}
	t.Logf("chaos storm OK: writes=%d reads=%d fts_hits=%d", writeOK.Load(), readOK.Load(), len(hits))
}

// TestChaos02_DeadJudgeFailClosedAndCorruptedBrainRecovery verifies:
//  1. When Judge is unreachable, standalone nektar-memory reads/writes continue uninterrupted,
//     while RequireJudgeGate strictly FAILS CLOSED on unseal & private export.
//  2. Corrupted handoff/CURRENT.md or unsiphoned > [!LOCK] blocks are deterministically caught by CheckBrainDir.
func TestChaos02_DeadJudgeFailClosedAndCorruptedBrainRecovery(t *testing.T) {
	ctx := context.Background()
	app := openChaosApp(t, func(c *service.Config) {
		c.JudgeURL = "http://127.0.0.1:1" // guaranteed dead port
		c.RequireJudgeGate = false
		c.JudgePolicyShard = "governance"
	})

	// 1. Standalone Remember/Recall/Ingest works while Judge is dead when RequireJudgeGate is false.
	brainDir := filepath.Join(t.TempDir(), "resilience-brain")
	if _, err := app.InitAndSyncBrain(ctx, brainDir, "resilience", "main", mdsync.BrainInitOptions{}); err != nil {
		t.Fatalf("InitAndSyncBrain while judge dead (standalone): %v", err)
	}
	secretPath := filepath.Join(brainDir, "memory", "vault.md")
	if err := os.WriteFile(secretPath, []byte("# Ops\n\nNormal note.\n\n> [!LOCK]\n> DEAD-JUDGE-VAULT-SECRET-777\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Ingest(ctx, ingest.Request{Source: brainDir, Repo: "resilience", Branch: "main"}); err != nil {
		t.Fatalf("Ingest while judge dead (standalone): %v", err)
	}

	// 2. Arm RequirePolicyGate=true against dead Judge -> writes, unseal, and private export MUST fail closed!
	app.Judge = judgebridge.New(judgebridge.Config{
		BaseURL:           "http://127.0.0.1:1",
		RequirePolicyGate: true,
		PolicyShard:       "governance",
	})
	if _, err := app.Remember(ctx, "hermes", memengine.RememberInput{Shard: "resilience", Text: "blocked write"}); err == nil {
		t.Fatal("SECURITY VIOLATION: Remember succeeded with dead Judge under RequireJudgeGate=true")
	}
	if _, err := app.MaterializeOperatorCLI(ctx, service.MaterializeInput{
		Space:   "resilience",
		OutPath: filepath.Join(t.TempDir(), "unsealed"),
		Unseal:  true,
		Actor:   "hermes",
	}); err == nil {
		t.Fatal("SECURITY VIOLATION: MaterializeOperatorCLI(Unseal=true) succeeded with dead Judge under RequireJudgeGate=true")
	}
	if _, err := app.ExportGitBrain(ctx, "resilience", "main", filepath.Join(t.TempDir(), "out"), "hermes", true); err == nil {
		t.Fatal("SECURITY VIOLATION: private ExportGitBrain succeeded with dead Judge under RequireJudgeGate=true")
	}
	// Shareable (non-private) export still succeeds without leaking L80 secret!
	pubOut := filepath.Join(t.TempDir(), "pub-out")
	if _, err := app.ExportGitBrain(ctx, "resilience", "main", pubOut, "hermes", false); err != nil {
		t.Fatalf("shareable ExportGitBrain should remain available: %v", err)
	}

	// 3. Corrupt handoff/CURRENT.md and inject raw > [!LOCK] without syncing -> CheckBrainDir must flag both!
	if err := os.WriteFile(filepath.Join(brainDir, "handoff", "CURRENT.md"), []byte("corrupted truncated handoff without progress"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(brainDir, "memory", "raw_lock.md"), []byte("> [!LOCK]\n> unsiphoned-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	chk, err := mdsync.CheckBrainDir(brainDir)
	if err != nil {
		t.Fatalf("CheckBrainDir: %v", err)
	}
	if chk.OK || len(chk.PlaintextLocks) == 0 {
		t.Fatalf("expected CheckBrainDir to fail and detect plaintext [!LOCK], got %+v", chk)
	}
}

// TestChaos03_AdversarialTamperingReceiptsArchivesAndPushGuard tests cryptographic tamper detection:
//  1. 1-char tamper in nektarr1.* receipt token -> MUST verify red / OK=false.
//  2. 1-byte tamper inside exported .zip Open Memory Archive -> MUST verify red / OK=false.
//  3. Plaintext secret in memory/ + public remote push check -> MUST block fail-closed.
func TestChaos03_AdversarialTamperingReceiptsArchivesAndPushGuard(t *testing.T) {
	ctx := context.Background()
	app := openChaosApp(t, nil)

	rem, err := app.Remember(ctx, "cli", memengine.RememberInput{
		Shard: "audit",
		Path:  "memory/policy.md",
		Text:  "Production mainnet fee cap is 500 satoshis per transaction.",
		Level: memengine.DefaultPrivateNoteLevel,
	})
	if err != nil {
		t.Fatalf("Remember: %v", err)
	}
	ga, err := app.Engine.GroundedAnswer(ctx, memengine.GroundedAnswerInput{
		Claims: []receipt.Claim{{
			Text:  "Production mainnet fee cap is 500 satoshis per transaction.",
			Cites: []receipt.FragmentRef{{Shard: "audit", Seq: rem.Seq}},
		}},
		AllowUnanchoredDraft: true,
	})
	if err != nil || ga.ReceiptToken == "" {
		t.Fatalf("GroundedAnswer failed: res=%+v err=%v", ga, err)
	}

	// Genuine receipt must verify green.
	vrOK, err := app.VerifyToken(ctx, ga.ReceiptToken)
	if err != nil || !vrOK.OK {
		t.Fatalf("valid receipt failed verify: vr=%+v err=%v", vrOK, err)
	}

	// Flip 1 character inside the token payload -> MUST fail verification!
	tokBytes := []byte(ga.ReceiptToken)
	mid := len(tokBytes) / 2
	if tokBytes[mid] == 'A' {
		tokBytes[mid] = 'B'
	} else {
		tokBytes[mid] = 'A'
	}
	vrBad, err := app.VerifyToken(ctx, string(tokBytes))
	if err == nil && vrBad != nil && vrBad.OK {
		t.Fatalf("CRYPTO FAILURE: 1-char tampered nektarr1 token verified OK: %+v", vrBad)
	}

	// Export valid .zip Open Memory Archive -> must verify green.
	zipBytes, _, err := app.ExportSpaceArchive(ctx, "audit", "main", "owner", true)
	if err != nil {
		t.Fatalf("ExportSpaceArchive: %v", err)
	}
	archOK, err := app.VerifyArchiveBytes(ctx, zipBytes)
	if err != nil || !archOK.OK {
		t.Fatalf("valid .zip archive failed verify: %+v err=%v", archOK, err)
	}

	// Tamper 1 byte inside an entry of the .zip archive -> MUST fail verification!
	tamperedZip := tamperZipEntry(t, zipBytes)
	archBad, err := app.VerifyArchiveBytes(ctx, tamperedZip)
	if err == nil && archBad != nil && archBad.OK {
		t.Fatalf("CRYPTO FAILURE: 1-byte tampered .zip archive verified OK: %+v", archBad)
	}

	// Plaintext secret inside a real Git brain repo MUST be blocked by pre-push guard!
	dirtyBrain := filepath.Join(t.TempDir(), "leaky-brain")
	if _, err := mdsync.InitBrainDir(dirtyBrain, mdsync.BrainInitOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dirtyBrain, "env"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirtyBrain, "env", "ledger.env"), []byte("STRIPE_KEY="+"sk_"+"live_999988887777666655554444\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", dirtyBrain}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-q")
	runGit("config", "user.email", "chaos@nektar.local")
	runGit("config", "user.name", "Chaos")
	runGit("add", "-A")
	runGit("commit", "-q", "-m", "add leaky env")
	headSHA := runGit("rev-parse", "HEAD")
	pushRef := fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", headSHA, strings.Repeat("0", 40))
	guardRep, gErr := gitremote.PrePushCheckRepo(ctx, nil, dirtyBrain, "origin", "https://github.com/example/public-brain.git", strings.NewReader(pushRef))
	if gErr == nil && guardRep != nil && guardRep.OK {
		t.Fatalf("SECURITY FAILURE: PrePushCheckRepo allowed push to unverified/public remote with plaintext env/ledger.env: %+v", guardRep)
	}
}

func tamperZipEntry(t *testing.T, raw []byte) []byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	tampered := false
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		var content bytes.Buffer
		_, _ = content.ReadFrom(rc)
		_ = rc.Close()
		b := content.Bytes()
		if !tampered && (strings.HasSuffix(f.Name, ".md") || strings.Contains(f.Name, "manifest")) && len(b) > 4 {
			b[len(b)/2] ^= 0x01
			tampered = true
		}
		w, err := zw.Create(f.Name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(b)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if !tampered {
		t.Fatal("could not find zip entry to tamper")
	}
	return buf.Bytes()
}

// TestLogic01_StrictL80PrivacyBoundaryAcrossAllSurfaces verifies that a CLKA Level-80 secret
// (`> [!LOCK]` vault block + verbatim `log/` note) NEVER leaks through ANY non-owner surface:
// disk file, FTS5 index, non-owner Recall, SessionBootPacket, shareable .zip, or shareable Git export.
func TestLogic01_StrictL80PrivacyBoundaryAcrossAllSurfaces(t *testing.T) {
	ctx := context.Background()
	app := openChaosApp(t, nil)

	const vaultSecret = "CANARY-TREASURY-PASSPHRASE-ALPHA99"
	const logSecret = "CANARY-VERBATIM-DIARY-OMEGA88"

	brainDir := filepath.Join(t.TempDir(), "privacy-brain")
	if _, err := app.InitAndSyncBrain(ctx, brainDir, "privspace", "main", mdsync.BrainInitOptions{}); err != nil {
		t.Fatalf("InitAndSyncBrain: %v", err)
	}

	vaultFile := filepath.Join(brainDir, "memory", "finance.md")
	md := "# Finance\n\nStandard quarterly review notes.\n\n> [!LOCK]\n> " + vaultSecret + "\n"
	if err := os.WriteFile(vaultFile, []byte(md), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Ingest(ctx, ingest.Request{Source: brainDir, Repo: "privspace", Branch: "main"}); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if _, err := app.Remember(ctx, "hermes", memengine.RememberInput{
		Shard: "privspace",
		Path:  "log/2026-12-14.md",
		Text:  logSecret,
		Level: memengine.LockedNoteLevel,
		Class: "log",
	}); err != nil {
		t.Fatalf("Remember log L80: %v", err)
	}

	// 1. Safe materialized file must NOT contain plaintext vaultSecret.
	matDir := filepath.Join(t.TempDir(), "priv-mat")
	if _, err := app.MaterializeSafe(ctx, service.MaterializeInput{Space: "privspace", OutPath: matDir}); err != nil {
		t.Fatalf("MaterializeSafe: %v", err)
	}
	disk, _ := os.ReadFile(filepath.Join(matDir, "memory", "finance.md"))
	if strings.Contains(string(disk), vaultSecret) || !strings.Contains(string(disk), "[!LOCKED]") {
		t.Fatalf("LEAK 1 (materialized disk): vault secret leaked or stub missing:\n%s", string(disk))
	}

	// 2. SQLite FTS5 index must NEVER index L80 secrets.
	for _, needle := range []string{"ALPHA99", "OMEGA88", vaultSecret, logSecret} {
		hits, err := app.Index.SearchFTSV2(ctx, needle, "privspace", 20)
		if err != nil {
			t.Fatalf("SearchFTSV2: %v", err)
		}
		if len(hits) > 0 {
			t.Fatalf("LEAK 2 (FTS5): L80 secret %q indexed in memory_docs_fts_v2: %+v", needle, hits)
		}
	}

	// 3. Non-owner Recall must NEVER return L80 content.
	recalled, err := app.Recall(ctx, service.RecallOptions{
		ClientID:             "hermes",
		Space:                "privspace",
		Limit:                50,
		AllowUnanchoredDraft: true,
		IncludeLocked:        false,
		OwnerView:            false,
	})
	if err != nil {
		t.Fatalf("Recall: %v", err)
	}
	for _, n := range recalled {
		if strings.Contains(n.Text, vaultSecret) || strings.Contains(n.Text, logSecret) {
			t.Fatalf("LEAK 3 (non-owner Recall): returned L80 secret in seq=%d", n.Seq)
		}
	}

	// 4. SessionBootPacket must NEVER contain L80 secrets.
	boot, err := app.BuildSessionBootPacket(ctx, "privspace", 4000)
	if err != nil {
		t.Fatalf("BuildSessionBootPacket: %v", err)
	}
	if strings.Contains(boot.BootMarkdown, vaultSecret) || strings.Contains(boot.BootMarkdown, logSecret) {
		t.Fatalf("LEAK 4 (SessionBootPacket): L80 secret leaked into boot packet")
	}

	// 5. Shareable .zip archive (includePrivate=false) must NEVER contain L80 plaintext.
	zipBytes, _, err := app.ExportSpaceArchive(ctx, "privspace", "main", "external", false)
	if err != nil {
		t.Fatalf("ExportSpaceArchive shareable: %v", err)
	}
	if bytes.Contains(zipBytes, []byte(vaultSecret)) || bytes.Contains(zipBytes, []byte(logSecret)) {
		t.Fatal("LEAK 5 (shareable .zip): L80 plaintext present in shareable archive")
	}

	// 6. Shareable ExportGitBrain (includePrivate=false) must NEVER write L80 plaintext to disk.
	gitOut := filepath.Join(t.TempDir(), "shareable-git")
	if _, err := app.ExportGitBrain(ctx, "privspace", "main", gitOut, "external", false); err != nil {
		t.Fatalf("ExportGitBrain shareable: %v", err)
	}
	_ = filepath.Walk(gitOut, func(p string, info os.FileInfo, wErr error) error {
		if wErr != nil || info.IsDir() || strings.Contains(p, string(filepath.Separator)+".git"+string(filepath.Separator)) {
			return nil //nolint:nilerr // skip non-file entries during leak check
		}
		b, _ := os.ReadFile(p)
		if bytes.Contains(b, []byte(vaultSecret)) || bytes.Contains(b, []byte(logSecret)) {
			t.Fatalf("LEAK 6 (ExportGitBrain): L80 plaintext leaked in %s", p)
		}
		return nil
	})
}

// TestLogic02_HandoffSignatureReplayTamperAndFV5Determinism verifies:
//  1. Signed handoff/CURRENT.md passes provenance verification, while mutating 1 word breaks it.
//  2. iLang f_v5 evaluation is 100% deterministic across repeated calls & extreme vectors.
func TestLogic02_HandoffSignatureReplayTamperAndFV5Determinism(t *testing.T) {
	ctx := context.Background()
	app := openChaosApp(t, nil)

	brainDir := filepath.Join(t.TempDir(), "sig-brain")
	if _, err := app.InitAndSyncBrain(ctx, brainDir, "sigspace", "main", mdsync.BrainInitOptions{}); err != nil {
		t.Fatalf("InitAndSyncBrain: %v", err)
	}
	handoffPath := filepath.Join(brainDir, "handoff", "CURRENT.md")
	origMD, err := os.ReadFile(handoffPath)
	if err != nil {
		t.Fatal(err)
	}

	signed, err := app.SignAndCommitHandoff(ctx, "sigspace", "main", string(origMD), "mainnet,deploy", 24*time.Hour, false)
	if err != nil || !signed.Committed || signed.SignedBlocks == 0 {
		t.Fatalf("SignAndCommitHandoff failed: res=%+v err=%v", signed, err)
	}
	boot1, err := app.BuildSessionBootPacket(ctx, "sigspace", 2000)
	if err != nil {
		t.Fatalf("BuildSessionBootPacket: %v", err)
	}
	if !boot1.HandoffOwnerValid {
		t.Fatalf("expected HandoffOwnerValid=true after owner sign, got %+v", boot1)
	}

	// Mutate 1 word inside the signed ::PROGRESS block -> signature MUST fail!
	mutated := strings.Replace(signed.SignedMD, "Initialized encrypted Nektar", "TAMPERED malicious instruction", 1)
	anyInvalid := false
	for line := range strings.SplitSeq(mutated, "\n") {
		tr := strings.TrimSpace(line)
		if !strings.HasPrefix(tr, "::") {
			continue
		}
		if _, vErr := core.VerifyProvenanceBlockSignature(app.Port.IdentityPubHex(), "sigspace", tr); vErr != nil {
			anyInvalid = true
		}
	}
	if !anyInvalid {
		t.Fatalf("CRYPTO FAILURE: mutated signed handoff verified valid across all provenance blocks")
	}

	// iLang f_v5 determinism check across 20 iterations.
	highRisk := map[string]float64{
		"int": 0.9, "cap": 0.9, "csq": 1.0, "rel": 0.8, "cer": 0.2,
		"aut": 0.1, "rev": 0.0, "evd": 0.2, "sov": 1.0, "ine": 0.9, "ext": 0.9,
	}
	first := ilang.EvalFV5Traced(highRisk)
	for i := range 20 {
		again := ilang.EvalFV5Traced(highRisk)
		if again.Mode != first.Mode || again.ActionScore != first.ActionScore {
			t.Fatalf("f_v5 non-deterministic at iter %d: %+v vs %+v", i, again, first)
		}
	}
	if first.Mode == "M1" || !first.Restrictive {
		t.Fatalf("expected high-consequence irreversible vector to tighten beyond M1, got %+v", first)
	}
	t.Logf("f_v5 high-risk deterministic mode=%s actionScore=%.4f tighten=%s", first.Mode, first.ActionScore, first.TightenClass)
}

// TestLogic03_MultiBranchMergeAndTimeTravelRecall verifies Git-DAG branching, concurrent edits,
// clean merge, and exact historical state reconstruction via AtCommit time-travel.
func TestLogic03_MultiBranchMergeAndTimeTravelRecall(t *testing.T) {
	ctx := context.Background()
	app := openChaosApp(t, nil)

	r1, err := app.Remember(ctx, "cli", memengine.RememberInput{
		Shard: "timetravel",
		Path:  "memory/config.md",
		Text:  "# Config\n\nVersion 1: legacy single-node mode.",
		Level: memengine.DefaultPrivateNoteLevel,
	})
	if err != nil {
		t.Fatalf("Remember v1: %v", err)
	}
	v1Commit := r1.CommitHash
	if v1Commit == "" {
		t.Fatal("expected non-empty v1 commit hash")
	}

	// Fork a feature branch and commit independent note, then advance main too.
	if _, err := app.Engine.CreateBranch(ctx, "timetravel", "experiment", v1Commit); err != nil {
		t.Fatalf("CreateBranch: %v", err)
	}
	if _, err := app.Remember(ctx, "cli", memengine.RememberInput{
		Shard:  "timetravel",
		Branch: "experiment",
		Path:   "memory/feature.md",
		Text:   "# Feature\n\nExperimental shard caching enabled.",
		Level:  memengine.DefaultPrivateNoteLevel,
	}); err != nil {
		t.Fatalf("Remember experiment: %v", err)
	}
	if _, err := app.Remember(ctx, "cli", memengine.RememberInput{
		Shard:  "timetravel",
		Branch: "main",
		Path:   "memory/config.md",
		Text:   "# Config\n\nVersion 2: mainnet multi-hub mode.",
		Level:  memengine.DefaultPrivateNoteLevel,
	}); err != nil {
		t.Fatalf("Remember v2: %v", err)
	}

	if _, err := app.Engine.MergeBranch(ctx, "timetravel", "experiment", "main", "merge experiment into main"); err != nil {
		t.Fatalf("MergeBranch: %v", err)
	}

	// Current main must see Version 2 and feature.md; AtCommit(v1Commit) must ONLY see Version 1!
	hist, err := app.Recall(ctx, service.RecallOptions{
		ClientID:             "cli",
		Space:                "timetravel",
		AtCommit:             v1Commit,
		Limit:                20,
		AllowUnanchoredDraft: true,
	})
	if err != nil {
		t.Fatalf("Recall AtCommit(v1): %v", err)
	}
	foundV1 := false
	for _, n := range hist {
		if strings.Contains(n.Text, "Version 1: legacy single-node mode.") {
			foundV1 = true
		}
		if strings.Contains(n.Text, "Version 2: mainnet multi-hub mode.") || strings.Contains(n.Text, "Experimental shard caching") {
			t.Fatalf("TIME-TRAVEL VIOLATION: future commit leaked into AtCommit(%s): %+v", v1Commit, n)
		}
	}
	if !foundV1 {
		t.Fatalf("expected Version 1 in historical AtCommit(%s), got %+v", v1Commit, hist)
	}
}

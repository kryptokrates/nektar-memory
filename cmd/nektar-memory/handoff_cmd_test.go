package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func TestCmdHandoff_IncludesVerifiedStateQuarantinedDeadEndsDirectivesAndScrubsSecrets(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "mem-data")
	repoRoot := filepath.Join(tmp, "checkout-repo")
	if err := os.MkdirAll(filepath.Join(repoRoot, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}

	app, err := service.Open(ctx, service.Config{
		DataDir: dataDir,
		Network: "memory",
	})
	if err != nil {
		t.Fatal(err)
	}
	space := memengine.ProjectSpacePrefix + memengine.ProjectSlug(repoRoot)

	// 1. Seed a standing directive, a locked secret note (must NEVER leak), and a verified work note.
	if _, err := app.Remember(ctx, "test", memengine.RememberInput{
		Shard: space,
		Path:  "directives/build.md",
		Text:  "Always compile with CGO_ENABLED=0 and run go test ./...",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Remember(ctx, "test", memengine.RememberInput{
		Shard: space,
		Path:  "secrets/prod.md",
		Level: 80,
		Text:  "PROD_SIGNING_SECRET=ultra-private-vault-value",
	}); err != nil {
		t.Fatal(err)
	}

	// 2. Seed an earlier discarded dead-end session + an active session with an accidental secret in Next/Goal.
	if err := app.Index.UpsertSessionCapsule(ctx, memindex.SessionCapsule{
		SessionID:         "sess-deadend-1",
		Client:            "claude",
		Space:             space,
		PromptGoal:        "Fix webhook duplicate billing",
		FilesModified:     []string{"internal/pay/webhook.go"},
		DiscardedAttempts: []string{"go test ./internal/pay (exit 1: nil pointer in dedup cache)"},
		MemoryLayer:       2,
		QualityTier:       "discarded",
		CreatedUnix:       1700000100,
		UpdatedUnix:       1700000150,
	}); err != nil {
		t.Fatal(err)
	}
	rawSecret := "sk-" + "proj-" + strings.Repeat("a1B2c3D4", 5)
	if err := app.Index.UpsertSessionCapsule(ctx, memindex.SessionCapsule{
		SessionID:          "sess-active-2",
		Client:             "claude",
		Space:              space,
		Branch:             "feat/webhook-dedup",
		PromptGoal:         "Deduplicate Stripe webhook events before switching to Codex",
		FilesModified:      []string{"internal/pay/webhook.go", "internal/pay/webhook_test.go"},
		VerificationRuns:   []string{"go test ./internal/pay"},
		StepSeq:            3,
		LastEditStep:       3,
		LastVerifyPassStep: 2, // Edit happened AFTER last verify pass -> must flag UNVERIFIED!
		CreatedUnix:        1700000200,
		UpdatedUnix:        1700000250,
	}); err != nil {
		t.Fatal(err)
	}
	_ = app.Close()

	outMDPath := filepath.Join(tmp, "HANDOFF.md")
	origOut := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	runErr := cmdHandoff([]string{
		"-data-dir", dataDir,
		"-memory-net",
		"-cwd", repoRoot,
		"-out", outMDPath,
		"-next", "Finish edge-case test with token " + rawSecret,
		"-json",
	})
	_ = w.Close()
	os.Stdout = origOut
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	if runErr != nil {
		t.Fatalf("cmdHandoff failed: %v", runErr)
	}

	var pkt handoffPacketResult
	if err := json.Unmarshal(buf.Bytes(), &pkt); err != nil {
		t.Fatalf("unmarshal handoff JSON: %v\nraw=%s", err, buf.String())
	}
	if !pkt.OK || pkt.Space != space || pkt.SessionID != "sess-active-2" {
		t.Fatalf("unexpected handoff metadata: %+v", pkt)
	}
	if !strings.HasPrefix(pkt.VerifyStatus, "UNVERIFIED") {
		t.Fatalf("expected UNVERIFIED status when LastEditStep(3) > LastVerifyPassStep(2), got %q", pkt.VerifyStatus)
	}
	if len(pkt.DeadEnds) == 0 || !strings.Contains(pkt.Markdown, "Quarantined Dead-Ends") || !strings.Contains(pkt.Markdown, "nil pointer in dedup cache") {
		t.Fatalf("expected quarantined dead-end in handoff packet:\n%s", pkt.Markdown)
	}
	if !strings.Contains(pkt.Markdown, "CGO_ENABLED=0") {
		t.Fatalf("expected standing directive in handoff packet:\n%s", pkt.Markdown)
	}
	if strings.Contains(pkt.Markdown, "ultra-private-vault-value") || strings.Contains(pkt.Markdown, rawSecret) {
		t.Fatalf("SECRET LEAKED into handoff packet!\n%s", pkt.Markdown)
	}
	diskBytes, err := os.ReadFile(outMDPath)
	if err != nil || string(diskBytes) != pkt.Markdown {
		t.Fatalf("expected written %s to match packet Markdown (err=%v)", outMDPath, err)
	}
	if !strings.HasPrefix(pkt.HandoffID, "hf-") || pkt.Status != "in_transit" || pkt.FromAgent != "claude" {
		t.Fatalf("expected handoffId/in_transit/fromAgent metadata, got %+v", pkt)
	}
}

func runHandoffCLIForTest(args []string) (string, error) {
	origOut := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		return "", err
	}
	os.Stdout = w
	runErr := cmdHandoff(args)
	_ = w.Close()
	os.Stdout = origOut
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	return buf.String(), runErr
}

func TestCmdHandoff_FaultMatrixWrongRecipientDuplicatePickupAndStaleHead(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "mem-data")
	repoRoot := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoRoot}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	git("init")
	git("config", "user.email", "test@example.com")
	git("config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(repoRoot, "a.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "a.txt")
	git("commit", "-m", "init")

	// 1. Emit handoff addressed specifically to codex at HEAD #1.
	emitOut, err := runHandoffCLIForTest([]string{"-data-dir", dataDir, "-memory-net", "-cwd", repoRoot, "-to", "codex", "-json"})
	if err != nil {
		t.Fatalf("emit handoff: %v", err)
	}
	var pkt handoffPacketResult
	if err := json.Unmarshal([]byte(emitOut), &pkt); err != nil {
		t.Fatalf("decode emit JSON: %v\n%s", err, emitOut)
	}
	if pkt.ToAgent != "codex" || pkt.BaseHead == "" || pkt.Status != "in_transit" {
		t.Fatalf("unexpected emitted handoff: %+v", pkt)
	}

	// 2. Wrong recipient (Case A) MUST fail closed.
	if _, err := runHandoffCLIForTest([]string{"-data-dir", dataDir, "-memory-net", "-cwd", repoRoot, "-accept", pkt.HandoffID, "-as", "cursor"}); err == nil || !strings.Contains(err.Error(), "REFUSED-WRONG-RECIPIENT") {
		t.Fatalf("expected REFUSED-WRONG-RECIPIENT, got %v", err)
	}

	// 3. Valid accept succeeds once.
	accOut, err := runHandoffCLIForTest([]string{"-data-dir", dataDir, "-memory-net", "-cwd", repoRoot, "-accept", pkt.HandoffID, "-as", "codex", "-json"})
	if err != nil {
		t.Fatalf("valid accept failed: %v", err)
	}
	var rec handoffDispatchRecord
	if err := json.Unmarshal([]byte(accOut), &rec); err != nil || rec.Status != "accepted" || rec.AcceptedBy != "codex" {
		t.Fatalf("unexpected accept record: %+v err=%v", rec, err)
	}

	// 4. Duplicate pickup (Case D) MUST fail closed.
	if _, err := runHandoffCLIForTest([]string{"-data-dir", dataDir, "-memory-net", "-cwd", repoRoot, "-accept", pkt.HandoffID, "-as", "codex"}); err == nil || !strings.Contains(err.Error(), "REFUSED-DUPLICATE-HANDOFF") {
		t.Fatalf("expected REFUSED-DUPLICATE-HANDOFF, got %v", err)
	}

	// 5. Stale predecessor HEAD mismatch MUST fail closed unless -allow-moved-head is passed.
	emitOut2, err := runHandoffCLIForTest([]string{"-data-dir", dataDir, "-memory-net", "-cwd", repoRoot, "-to", "hermes", "-json"})
	if err != nil {
		t.Fatalf("emit handoff #2: %v", err)
	}
	var pkt2 handoffPacketResult
	if err := json.Unmarshal([]byte(emitOut2), &pkt2); err != nil {
		t.Fatalf("decode emit #2: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "a.txt"), []byte("v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "a.txt")
	git("commit", "-m", "advance head")
	if _, err := runHandoffCLIForTest([]string{"-data-dir", dataDir, "-memory-net", "-cwd", repoRoot, "-accept", pkt2.HandoffID, "-as", "hermes"}); err == nil || !strings.Contains(err.Error(), "REFUSED-STALE-HEAD") {
		t.Fatalf("expected REFUSED-STALE-HEAD, got %v", err)
	}
}

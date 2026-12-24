package service

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/ilang"
	"github.com/kryptokrates/nektar-memory/internal/mdsync"
)

func TestBrainLifecycle_EncryptedLock_BootPacket_HandoffReview_GitExport(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	app, err := Open(ctx, Config{
		DataDir:  filepath.Join(tmp, "data"),
		Network:  "memory",
		InMemory: true,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	// 1. Initialize Mem-Forever compatible brain folder + inject a secret inside > [!LOCK].
	brainDir := filepath.Join(tmp, "my-brain")
	if _, err := mdsync.InitBrainDir(brainDir, mdsync.BrainInitOptions{
		OwnerName: "Alice",
		AgentName: "Hermes",
		Project:   "nektar-pilot",
		Date:      "2026-12-14",
	}); err != nil {
		t.Fatalf("InitBrainDir: %v", err)
	}
	secretPath := filepath.Join(brainDir, "memory", "keys.md")
	secretContent := "# API Keys\n\n> [!LOCK]\n> PROD_SECRET_DO_NOT_LEAK=sk-live-999999\n"
	if err := os.WriteFile(secretPath, []byte(secretContent), 0o600); err != nil {
		t.Fatal(err)
	}

	syncRes, err := app.InitAndSyncBrain(ctx, brainDir, "brain-pilot", "main", mdsync.BrainInitOptions{
		Project: "nektar-pilot",
	})
	if err != nil {
		t.Fatalf("InitAndSyncBrain: %v", err)
	}
	if syncRes.Ingest == nil || syncRes.Ingest.SiphonedLocks != 1 {
		t.Fatalf("expected 1 siphoned [!LOCK] secret, got %+v", syncRes.Ingest)
	}
	// Verify materialized safe output replaces secret with tamper-evident [!LOCKED] stub (zero plaintext)!
	matDir := filepath.Join(tmp, "mat-safe")
	if _, err := app.MaterializeSafe(ctx, MaterializeInput{
		Space:   "brain-pilot",
		OutPath: matDir,
		Format:  "auto",
	}); err != nil {
		t.Fatalf("MaterializeSafe: %v", err)
	}
	onDisk, err := os.ReadFile(filepath.Join(matDir, "memory", "keys.md"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(onDisk), "PROD_SECRET_DO_NOT_LEAK") || !strings.Contains(string(onDisk), "[!LOCKED]") {
		t.Fatalf("expected [!LOCK] secret redacted to [!LOCKED] stub in materialized file, got:\n%s", string(onDisk))
	}

	// 2. Build compact ~400-token Session Boot Packet -> includes ::PROGRESS, zero Locked plaintext!
	pkt, err := app.BuildSessionBootPacket(ctx, "brain-pilot", 1800)
	if err != nil {
		t.Fatalf("BuildSessionBootPacket: %v", err)
	}
	if pkt.Progress == nil || pkt.Progress.Date != "2026-12-14" {
		t.Fatalf("expected parsed ::PROGRESS in boot packet, got %+v", pkt)
	}
	if pkt.WithheldLocked < 1 {
		t.Fatalf("expected locked note withheld count >= 1, got %+v", pkt)
	}
	if strings.Contains(pkt.BootMarkdown, "PROD_SECRET_DO_NOT_LEAK") {
		t.Fatalf("CRITICAL: Locked secret leaked into SessionBootPacket!")
	}
	if pkt.Bytes > 1900 {
		t.Fatalf("boot packet exceeded budget: %d bytes", pkt.Bytes)
	}

	// 3. Cross-model HandoffReview:
	// First commit a handoff with an unverified item.
	h1 := "# Current Handoff\n\n" + ilang.FormatProgressBlock(ilang.ProgressEntry{
		Date:       "2026-12-14",
		Done:       "Set up Spend Vault",
		Next:       "Wire Hermes hook",
		Unverified: "Mainnet broadcast latency",
	}) + "\n\n## Active Context\n\n- Vault ready.\n"
	c1, err := app.ReviewAndCommitHandoff(ctx, "claude", "brain-pilot", "main", h1, true, false)
	if err != nil || !c1.Committed || c1.ReceiptToken == "" {
		t.Fatalf("expected first handoff committed with receipt, got c1=%+v err=%v", c1, err)
	}
	// Verify receipt token offline!
	vr, err := app.VerifyToken(ctx, c1.ReceiptToken)
	if err != nil || !vr.OK {
		t.Fatalf("expected handoff receipt to verify cleanly, got vr=%+v err=%v", vr, err)
	}

	// Rival model tries to silently drop `Unverified: Mainnet broadcast latency` -> flagged `for_owner` and NOT committed!
	hDrop := "# Current Handoff\n\n" + ilang.FormatProgressBlock(ilang.ProgressEntry{
		Date:       "2026-12-14",
		Done:       "Wired Hermes hook",
		Next:       "Ship v0.5.5",
		Unverified: "none",
	}) + "\n\n## Active Context\n\n- Done.\n"
	cDrop, err := app.ReviewAndCommitHandoff(ctx, "codex", "brain-pilot", "main", hDrop, false, false)
	if err != nil {
		t.Fatalf("ReviewAndCommitHandoff(drop): %v", err)
	}
	if cDrop.Committed || cDrop.Review.Status != "for_owner" {
		t.Fatalf("expected dropped unverified item to block commit as for_owner, got %+v", cDrop)
	}

	// 4. Bi-directional standard Git export (pure Go, zero git binary) -> zero Locked plaintext leaked!
	exportDir := filepath.Join(tmp, "exported-git-brain")
	gitRes, err := app.ExportGitBrain(ctx, "brain-pilot", "main", exportDir, "owner", false)
	if err != nil {
		t.Fatalf("ExportGitBrain: %v", err)
	}
	if gitRes.CommitCount == 0 {
		t.Fatalf("expected >= 1 git commit written, got %+v", gitRes)
	}
	if _, err := os.Stat(filepath.Join(exportDir, ".git", "HEAD")); err != nil {
		t.Fatalf("expected real .git/HEAD in exported workspace: %v", err)
	}
	// Walk exported files and ensure no Locked plaintext exists anywhere!
	_ = filepath.WalkDir(exportDir, func(path string, d os.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() || strings.Contains(path, string(filepath.Separator)+".git"+string(filepath.Separator)) {
			return nil //nolint:nilerr // skip non-file entries during export scan
		}
		if b, rErr := os.ReadFile(path); rErr == nil && strings.Contains(string(b), "PROD_SECRET_DO_NOT_LEAK") {
			t.Fatalf("CRITICAL: Locked secret leaked into shareable git-brain export at %s", path)
		}
		return nil
	})
}

func TestBrainPaste_OverlayExclude_AndOwnerConfirmExclude(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	app, err := Open(ctx, Config{
		DataDir:  filepath.Join(tmp, "data"),
		Network:  "memory",
		InMemory: true,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	// Seal one door into bsecret:// and verify BuildBrainPastePacket omits its value!
	dm := doors.NewManager(app.DB, app.Port, nil)
	const doorSecretValue = "SUPER_SECRET_DB_PASSWORD_999"
	if _, err := dm.AddDoor(ctx, doors.AddDoorInput{
		Vault: "paste-space",
		Name:  "PROD_DB",
		Door:  "postgres://db.internal:5432",
		Kind:  "password",
		Value: []byte(doorSecretValue),
		Scope: []string{"db"},
	}); err != nil {
		t.Fatalf("AddDoor: %v", err)
	}

	leakedKey := "sk-ant-" + strings.Repeat("Z9y8X7", 4)
	initialHandoff := "# Current Handoff\n\n" +
		"::STATE{@TASK, name:verify failover, note:key " + leakedKey + "}\n" +
		"::PROGRESS{date:2026-12-14|done:setup|next:identify primary_region|unverified:none}\n"
	if _, err := app.ReviewAndCommitHandoff(ctx, "cli", "paste-space", "main", initialHandoff, true, false); err != nil {
		t.Fatalf("initial handoff commit: %v", err)
	}

	pastePkt, err := app.BuildBrainPastePacket(ctx, "paste-space", "main", "", "auto")
	if err != nil {
		t.Fatalf("BuildBrainPastePacket: %v", err)
	}
	if strings.Contains(pastePkt.PasteText, doorSecretValue) || strings.Contains(pastePkt.PasteText, leakedKey) {
		t.Fatalf("CRITICAL: paste packet leaked secret:\n%s", pastePkt.PasteText)
	}
	// Since handoff/ no longer skips Secret Door harvesting, leakedKey is vaulted at write time (zero plaintext rest).
	if pastePkt.DoorsCount != 2 || pastePkt.MaskedSecrets != 0 || !strings.Contains(pastePkt.PasteText, "{{ANTHROPIC_API_KEY}}") {
		t.Fatalf("expected 2 secret-free doors with write-time vaulted {{ANTHROPIC_API_KEY}}, got %+v\n%s", pastePkt, pastePkt.PasteText)
	}

	// Simulate zero-tool web-chat returning fenced ::PROGRESS + ::EXCLUDE blocks, merged via --overlay!
	webReply := "```\n" +
		"::PROGRESS{date:2026-12-14|done:setup|next:identify primary_region|unverified:primary_region}\n" +
		"::EXCLUDE{primary_region|candidates:us-east;eu-central|out:us-east(@PROD_DB)|left:eu-central|conf:tentative|by:agent_inferred}\n" +
		"```\n"
	ovRes, err := app.ReviewAndCommitHandoffExt(ctx, "web-paste", "paste-space", "main", webReply, true, true, false)
	if err != nil || !ovRes.Committed {
		t.Fatalf("overlay handoff review failed: res=%+v err=%v", ovRes, err)
	}

	// Owner confirms `primary_region` -> promotes `left:eu-central` to BRC-100-signed ::FACT while keeping ::EXCLUDE trail!
	confRes, err := app.ConfirmBrainExclude(ctx, "paste-space", "main", "", "", "primary_region", false)
	if err != nil {
		t.Fatalf("ConfirmBrainExclude: %v", err)
	}
	if confRes.OpenGap || confRes.LeftValue != "eu-central" || !strings.Contains(confRes.SignedFact, "sig:") {
		t.Fatalf("expected BRC-100-signed ::FACT for eu-central, got %+v", confRes)
	}
	if !strings.Contains(confRes.UpdatedMarkdown, "::EXCLUDE{primary_region|") || !strings.Contains(confRes.UpdatedMarkdown, "::FACT{key:primary_region|") {
		t.Fatalf("expected both ::EXCLUDE trail and ::FACT in committed markdown:\n%s", confRes.UpdatedMarkdown)
	}
}

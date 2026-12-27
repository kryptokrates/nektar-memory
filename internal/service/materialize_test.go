package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/ingest"
	"github.com/kryptokrates/nektar-memory/internal/materialize"
)

func TestMaterialize_LosslessRoundTrip_MarkdownAndPlainText_WithLocks(t *testing.T) {
	ctx := context.Background()
	app, err := Open(ctx, Config{Network: "memory", DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	srcDir := t.TempDir()
	origMD := strings.Join([]string{
		"---",
		"title: \"System Blueprint\"",
		"tags: [architecture, obsidian]",
		"aliases: [blueprint]",
		"---",
		"",
		"Intro paragraph before first heading with [[Index|Root Index]].",
		"",
		"# Authentication",
		"",
		"Tokens use deterministic secp256k1 verification.",
		"",
		"```go",
		"// Heading inside code block must NOT split slots:",
		"# Not A Heading",
		"func Verify() bool { return true }",
		"```",
		"",
		"> [!LOCK]",
		"> Master seed resides in hardware slot 7.",
		"> Backup PIN: 9941-8820.",
		"",
		"## Rate Limits",
		"",
		"Default burst is 120 req/min.",
		"",
	}, "\n")

	origTXT := strings.Join([]string{
		"OPERATIONS RUNBOOK (PLAIN TEXT)",
		"===============================",
		"",
		"1. Failover checks run every 30 seconds across primary and secondary nodes.",
		"",
		"2. Emergency credentials: [LOCK]root-passphrase=horse-staple-battery-42[/LOCK] (never share in tickets).",
		"",
		"3. Escalate to on-call engineer after 2 consecutive failures.",
		"",
	}, "\n")

	if err := os.MkdirAll(filepath.Join(srcDir, "docs"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "docs", "blueprint.md"), []byte(origMD), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "ops-runbook.txt"), []byte(origTXT), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Shatter both .md and .txt into fragments.
	ingRes, err := app.Ingest(ctx, ingest.Request{Source: srcDir, Repo: "universal-space"})
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if ingRes.CommittedFiles != 2 || ingRes.SiphonedLocks != 2 {
		t.Fatalf("expected 2 committed files and 2 siphoned Level-80 locks, got %+v", ingRes)
	}

	// Delete the original directory completely so disk holds zero copies!
	if err := os.RemoveAll(srcDir); err != nil {
		t.Fatal(err)
	}

	// 2. Safe default reconstruction (Safe/MCP mode): Level-80 locks render as placeholders, ZERO secret leakage!
	safeDir := t.TempDir()
	safeOut, err := app.MaterializeSafe(ctx, MaterializeInput{
		Space:   "universal-space",
		OutPath: safeDir,
		Format:  "auto",
	})
	if err != nil {
		t.Fatalf("MaterializeSafe: %v", err)
	}
	if safeOut.RedactedLocks != 2 || safeOut.UnsealedLocks != 0 {
		t.Fatalf("expected 2 redacted locks and 0 unsealed, got %+v", safeOut.Result)
	}
	safeMDBytes, err := os.ReadFile(filepath.Join(safeDir, "docs", "blueprint.md"))
	if err != nil {
		t.Fatal(err)
	}
	safeTXTBytes, err := os.ReadFile(filepath.Join(safeDir, "ops-runbook.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(safeMDBytes), "9941-8820") || !strings.Contains(string(safeMDBytes), "> [!LOCKED]") {
		t.Fatalf("safe .md leaked secret or missed [!LOCKED] placeholder:\n%s", string(safeMDBytes))
	}
	if strings.Contains(string(safeTXTBytes), "horse-staple-battery-42") || !strings.Contains(string(safeTXTBytes), "[LOCKED: universal-space#") {
		t.Fatalf("safe .txt leaked secret or missed [LOCKED: ...] placeholder:\n%s", string(safeTXTBytes))
	}

	// 3. MCP/Safe fence MUST reject Unseal=true.
	if _, err := app.MaterializeSafe(ctx, MaterializeInput{
		Space:   "universal-space",
		OutPath: t.TempDir(),
		Unseal:  true,
	}); !errors.Is(err, materialize.ErrUnsealForbidden) {
		t.Fatalf("expected ErrUnsealForbidden on MaterializeSafe(Unseal=true), got %v", err)
	}

	// 4. Local Operator CLI --unseal reconstructs BOTH .md and .txt 1:1 BYTE-FOR-BYTE!
	unsealedDir := t.TempDir()
	unsealOut, err := app.MaterializeOperatorCLI(ctx, MaterializeInput{
		Space:   "universal-space",
		OutPath: unsealedDir,
		Format:  "auto",
		Unseal:  true,
	})
	if err != nil {
		t.Fatalf("MaterializeOperatorCLI(Unseal=true): %v", err)
	}
	if unsealOut.UnsealedLocks != 2 {
		t.Fatalf("expected 2 unsealed locks, got %+v", unsealOut.Result)
	}
	gotMD, err := os.ReadFile(filepath.Join(unsealedDir, "docs", "blueprint.md"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotMD) != origMD {
		t.Fatalf("1:1 lossless .md mismatch!\n--- GOT ---\n%q\n--- WANT ---\n%q", string(gotMD), origMD)
	}
	gotTXT, err := os.ReadFile(filepath.Join(unsealedDir, "ops-runbook.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotTXT) != origTXT {
		t.Fatalf("1:1 lossless .txt mismatch!\n--- GOT ---\n%q\n--- WANT ---\n%q", string(gotTXT), origTXT)
	}
}

func TestMaterialize_SlotEvolution_HistoricalTimeTravel_Formats_AndAntiClobber(t *testing.T) {
	ctx := context.Background()
	app, err := Open(ctx, Config{Network: "memory", DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	// 1. Ingest a 2-section Markdown doc and tag commit v1.
	srcDir := t.TempDir()
	docPath := filepath.Join(srcDir, "SPEC.md")
	v1Doc := "# Overview\n\nVersion 1 overview.\n\n## Limits\n\nMax timeout is 5s.\n"
	if err := os.WriteFile(docPath, []byte(v1Doc), 0o600); err != nil {
		t.Fatal(err)
	}
	ing1, err := app.Ingest(ctx, ingest.Request{Source: srcDir, Repo: "evo-space", SplitHeadings: true})
	if err != nil {
		t.Fatalf("Ingest v1: %v", err)
	}
	v1Commit := ing1.HeadCommit
	if _, err := app.Engine.CreateTag(ctx, "evo-space", "v1.0", v1Commit, "initial spec"); err != nil {
		t.Fatalf("CreateTag: %v", err)
	}

	// Find the "## Limits" slot fragment and supersede ONLY that single slot via Remember (zero disk files involved!).
	frags, err := app.DB.ListFragments("evo-space")
	if err != nil {
		t.Fatal(err)
	}
	var limitsSlotSeq int64
	var limitsSlotPath string
	for _, f := range frags {
		if strings.Contains(f.Path, "#slot_") && strings.Contains(f.Path, "limits") {
			limitsSlotSeq = f.Seq
			limitsSlotPath = f.Path
			break
		}
	}
	if limitsSlotSeq == 0 {
		t.Fatalf("could not locate limits slot fragment in %+v", frags)
	}

	// Non-owner AI agents cannot supersede an ingested Primary document slot.
	if _, err := app.Remember(ctx, "codex", memengine.RememberInput{
		Shard: "evo-space",
		Path:  limitsSlotPath,
		Class: materialize.DocSlotClass,
		Text:  "## Limits\n\nUnauthorized AI rewrite.",
		Refines: []core.RefinementEdge{{
			Kind:        core.RefinementSupersedes,
			TargetShard: "evo-space",
			TargetSeq:   limitsSlotSeq,
			Reason:      "slot-update",
		}},
	}); !errors.Is(err, ErrBrainProvenanceRejected) {
		t.Fatalf("expected ErrBrainProvenanceRejected when non-owner codex supersedes ingested Primary slot, got %v", err)
	}

	// Owner supersedes ONLY that single Primary slot via Remember (zero disk files involved!).
	if _, err := app.Remember(ctx, "owner", memengine.RememberInput{
		Shard: "evo-space",
		Path:  limitsSlotPath,
		Class: materialize.DocSlotClass,
		Text:  "## Limits\n\nMax timeout is 30s (updated by owner slot fragment).",
		Refines: []core.RefinementEdge{{
			Kind:        core.RefinementSupersedes,
			TargetShard: "evo-space",
			TargetSeq:   limitsSlotSeq,
			Reason:      "slot-update",
		}},
	}); err != nil {
		t.Fatalf("Remember slot supersede: %v", err)
	}

	// Also add a free-standing verified agent memory (never came from a file!).
	if _, err := app.Remember(ctx, "claude", memengine.RememberInput{
		Shard: "evo-space",
		Path:  "memory/work/2026-12-21-retry-fix.md",
		Class: "practical_verified",
		Text:  "# Exponential Backoff Fix\n\nCapped retry jitter in `internal/client/retry.go` so `go test ./...` passes.",
	}); err != nil {
		t.Fatalf("Remember free-standing fix: %v", err)
	}

	// 2. Materialize HEAD in Markdown format -> gets updated slot ("30s"), free-standing fix with YAML frontmatter, and MEMORY.md MOC!
	obsDir := t.TempDir()
	obsOut, err := app.MaterializeSafe(ctx, MaterializeInput{
		Space:   "evo-space",
		OutPath: obsDir,
		Format:  "md",
	})
	if err != nil {
		t.Fatalf("Materialize(md): %v", err)
	}
	headSpec, err := os.ReadFile(filepath.Join(obsDir, "SPEC.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(headSpec), "Version 1 overview.") || !strings.Contains(string(headSpec), "Max timeout is 30s") {
		t.Fatalf("expected evolved slot assembled into SPEC.md, got:\n%s", string(headSpec))
	}
	mocBytes, err := os.ReadFile(filepath.Join(obsDir, "MEMORY.md"))
	if err != nil {
		t.Fatalf("expected generated MEMORY.md MOC: %v", err)
	}
	if !strings.Contains(string(mocBytes), "[SPEC.md](SPEC.md)") || !strings.Contains(string(mocBytes), "[memory/work/2026-12-21-retry-fix.md](memory/work/2026-12-21-retry-fix.md)") {
		t.Fatalf("expected standard Markdown links in MEMORY.md MOC, got:\n%s", string(mocBytes))
	}
	if len(obsOut.MaterializedFiles) < 3 {
		t.Fatalf("expected >=3 materialized files, got %+v", obsOut.MaterializedFiles)
	}

	// 3. Anti-Clobber Drift Guard: simulate accidental manual edit on disk -> materialize MUST NOT overwrite!
	manualEdit := string(headSpec) + "\nManual note typed on disk!\n"
	if err := os.WriteFile(filepath.Join(obsDir, "SPEC.md"), []byte(manualEdit), 0o600); err != nil {
		t.Fatal(err)
	}
	driftOut, err := app.MaterializeSafe(ctx, MaterializeInput{
		Space:   "evo-space",
		OutPath: obsDir,
		Format:  "md",
	})
	if err != nil {
		t.Fatalf("Materialize after manual edit: %v", err)
	}
	if len(driftOut.SkippedModifiedOnDisk) != 1 || driftOut.SkippedModifiedOnDisk[0].Path != "SPEC.md" {
		t.Fatalf("expected SPEC.md protected by anti-clobber guard, got %+v", driftOut.SkippedModifiedOnDisk)
	}
	stillManual, _ := os.ReadFile(filepath.Join(obsDir, "SPEC.md"))
	if string(stillManual) != manualEdit {
		t.Fatalf("CRITICAL: manual disk edit was silently clobbered!")
	}

	// 4. Historical Time-Travel (`--at v1.0`) reconstructs the exact original 5s SPEC.md!
	histDir := t.TempDir()
	if _, err := app.MaterializeSafe(ctx, MaterializeInput{
		Space:   "evo-space",
		OutPath: histDir,
		Format:  "auto",
		AtRef:   "v1.0",
	}); err != nil {
		t.Fatalf("Materialize(--at v1.0): %v", err)
	}
	histSpec, err := os.ReadFile(filepath.Join(histDir, "SPEC.md"))
	if err != nil {
		t.Fatal(err)
	}
	if string(histSpec) != v1Doc {
		t.Fatalf("historical time-travel mismatch!\ngot:  %q\nwant: %q", string(histSpec), v1Doc)
	}
	if _, err := os.Stat(filepath.Join(histDir, "memory", "work", "2026-12-21-retry-fix.md")); !os.IsNotExist(err) {
		t.Fatalf("later memory should not exist at tag v1.0")
	}

	// 5. Standard Markdown (`md`) uses portable links & plain blockquotes (no Obsidian wikilinks/callouts).
	mdDir := t.TempDir()
	if _, err := app.MaterializeSafe(ctx, MaterializeInput{
		Space:   "evo-space",
		OutPath: mdDir,
		Format:  "md",
	}); err != nil {
		t.Fatalf("Materialize(md): %v", err)
	}
	mdMOC, err := os.ReadFile(filepath.Join(mdDir, "MEMORY.md"))
	if err != nil {
		t.Fatalf("expected MEMORY.md in md profile: %v", err)
	}
	mdMOCStr := string(mdMOC)
	if !strings.Contains(mdMOCStr, "[SPEC.md](SPEC.md)") || !strings.Contains(mdMOCStr, "[memory/work/2026-12-21-retry-fix.md](memory/work/2026-12-21-retry-fix.md)") {
		t.Fatalf("expected standard Markdown links in format=md MEMORY.md, got:\n%s", mdMOCStr)
	}
	if strings.Contains(mdMOCStr, "[[") || strings.Contains(mdMOCStr, "[!INFO]") {
		t.Fatalf("expected no Obsidian wikilinks/callouts in format=md MEMORY.md, got:\n%s", mdMOCStr)
	}

	// 6. Universal Format Renderers: `txt` and `llms-txt`!
	txtDir := t.TempDir()
	if _, err := app.MaterializeSafe(ctx, MaterializeInput{
		Space:   "evo-space",
		OutPath: txtDir,
		Format:  "txt",
	}); err != nil {
		t.Fatalf("Materialize(txt): %v", err)
	}
	if _, err := os.Stat(filepath.Join(txtDir, "SPEC.txt")); err != nil {
		t.Fatalf("expected SPEC.txt in txt profile: %v", err)
	}
	if _, err := os.Stat(filepath.Join(txtDir, "MEMORY.txt")); err != nil {
		t.Fatalf("expected MEMORY.txt index in txt profile: %v", err)
	}

	llmsDir := t.TempDir()
	if _, err := app.MaterializeSafe(ctx, MaterializeInput{
		Space:   "evo-space",
		OutPath: llmsDir,
		Format:  "llms-txt",
	}); err != nil {
		t.Fatalf("Materialize(llms-txt): %v", err)
	}
	llmsFull, err := os.ReadFile(filepath.Join(llmsDir, "llms-full.txt"))
	if err != nil {
		t.Fatalf("expected llms-full.txt: %v", err)
	}
	if !strings.Contains(string(llmsFull), "Max timeout is 30s") || !strings.Contains(string(llmsFull), "Exponential Backoff Fix") {
		t.Fatalf("unexpected llms-full.txt content:\n%s", string(llmsFull))
	}
}

func TestMaterialize_AllFourFileIndependenceGaps_Closed(t *testing.T) {
	ctx := context.Background()
	app, err := Open(ctx, Config{Network: "memory", DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	// Gap 1: Direct pathless app.Remember with inline > [!LOCK] & [LOCK]...[/LOCK] siphons secrets to Level 80!
	remRes, err := app.Remember(ctx, "claude", memengine.RememberInput{
		Shard: "airtight-space",
		Text:  "# API Setup\n\nPublic endpoint is https://api.nektar.run.\n\n> [!LOCK]\n> SIGNING_PEPPER_SECRET_7788\n\nInline token: [LOCK]BEARER_SUPER_SECRET_99[/LOCK]\n",
	})
	if err != nil {
		t.Fatalf("Remember inline locks: %v", err)
	}
	storedMain, err := app.DB.GetFragment("airtight-space", remRes.Seq)
	if err != nil {
		t.Fatal(err)
	}
	mainPlain, _ := app.Engine.OpenLocalFragmentPreview(ctx, storedMain)
	if strings.Contains(mainPlain, "SIGNING_PEPPER_SECRET_7788") || strings.Contains(mainPlain, "BEARER_SUPER_SECRET_99") {
		t.Fatalf("CRITICAL: inline secret remained in Level-25 Remember fragment:\n%s", mainPlain)
	}

	// Gap 2: Multiple spine-less #section fragments + RefinementRefines Level-80 child vault constraint!
	_, _ = app.Remember(ctx, "owner", memengine.RememberInput{
		Shard: "airtight-space", Path: "PLAN.md#intro", Class: "plan-section",
		Text: "# Master Plan\n\nIntro overview.",
	})
	_, _ = app.Remember(ctx, "owner", memengine.RememberInput{
		Shard: "airtight-space", Path: "PLAN.md#auth", Class: "plan-section",
		Text: "## Auth\n\nUses mutual secp256k1.",
	})
	pricingRes, err := app.Remember(ctx, "owner", memengine.RememberInput{
		Shard: "airtight-space", Path: "PLAN.md#pricing", Class: "plan-section",
		Text: "## Pricing\n\nPublic tier is $19/mo.",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = app.Engine.Remember(ctx, memengine.RememberInput{
		Shard: "airtight-space", Path: "PLAN.md#pricing.__only_me_0", Class: materialize.LockVaultClass,
		Level: materialize.LockVaultLevel, PreserveTree: true,
		Text: "Margin floor is 72%.",
		Refines: []core.RefinementEdge{{
			Kind: core.RefinementRefines, TargetShard: "airtight-space", TargetSeq: pricingRes.Seq, Reason: "only-me-vault-constraint",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Gap 3: Simulated cross-machine Seq renumbering + re-encryption (bogus Seq 99999 & bogus EH, valid lockPath)!
	_, err = app.Engine.Remember(ctx, memengine.RememberInput{
		Shard: "airtight-space", Path: "docs/migrated.md#__lock_0", Class: materialize.LockVaultClass,
		Level: materialize.LockVaultLevel, PreserveTree: true,
		Text: "SURVIVED_CROSS_MACHINE_SEQ_RENUMBER_4242",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = app.Engine.Remember(ctx, memengine.RememberInput{
		Shard: "airtight-space", Path: "docs/migrated.md",
		Text: "# Migrated Doc\n\n" + materialize.FormatLockRefToken("airtight-space", 99999, "deadbeefdeadbeef", materialize.LockSyntaxMDCallout, "docs/migrated.md#__lock_0") + "\n",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Gap 4: Binary PNG attachment with CRLF (0x0D 0x0A) bytes inside header!
	binSrcDir := t.TempDir()
	pngBytes := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01, 0x02, 0x0d, 0x0a, 0xff, 0xfe}
	if err := os.MkdirAll(filepath.Join(binSrcDir, "assets"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binSrcDir, "assets", "arch.png"), pngBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Ingest(ctx, ingest.Request{Source: binSrcDir, Repo: "airtight-space", IncludeRaw: true}); err != nil {
		t.Fatalf("Ingest PNG: %v", err)
	}
	_ = os.RemoveAll(binSrcDir)

	// Materialize Safe: verify all 4 cases produce clean files with zero secret leakage + intact binary PNG!
	safeDir := t.TempDir()
	if _, err := app.MaterializeSafe(ctx, MaterializeInput{
		Space:   "airtight-space",
		OutPath: safeDir,
		Format:  "auto",
	}); err != nil {
		t.Fatalf("MaterializeSafe: %v", err)
	}
	planBytes, err := os.ReadFile(filepath.Join(safeDir, "PLAN.md"))
	if err != nil {
		t.Fatalf("read PLAN.md: %v", err)
	}
	planStr := string(planBytes)
	if !strings.Contains(planStr, "# Master Plan") || !strings.Contains(planStr, "## Auth") || !strings.Contains(planStr, "## Pricing") || !strings.Contains(planStr, "[!LOCKED]") || strings.Contains(planStr, "72%") {
		t.Fatalf("Gap 2 failed: expected all 3 coalesced sections + [!LOCKED] stub in PLAN.md, got:\n%s", planStr)
	}
	gotPNG, err := os.ReadFile(filepath.Join(safeDir, "assets", "arch.png"))
	if err != nil {
		t.Fatalf("Gap 4 failed: binary arch.png not materialized: %v", err)
	}
	if string(gotPNG) != string(pngBytes) {
		t.Fatalf("Gap 4 failed: binary PNG bytes corrupted during materialize (got %x, want %x)", gotPNG, pngBytes)
	}

	// Materialize Operator --unseal: verify Gap 1, Gap 2, and Gap 3 all decrypt cleanly!
	unsealDir := t.TempDir()
	if _, err := app.MaterializeOperatorCLI(ctx, MaterializeInput{
		Space:   "airtight-space",
		OutPath: unsealDir,
		Format:  "auto",
		Unseal:  true,
	}); err != nil {
		t.Fatalf("MaterializeOperatorCLI(Unseal): %v", err)
	}
	noteFile := filepath.Join(unsealDir, "memory", "notes")
	entries, err := os.ReadDir(noteFile)
	if err != nil || len(entries) == 0 {
		t.Fatalf("Gap 1 failed: expected materialized pathless note in %s: %v", noteFile, err)
	}
	inlineBytes, _ := os.ReadFile(filepath.Join(noteFile, entries[0].Name()))
	if !strings.Contains(string(inlineBytes), "SIGNING_PEPPER_SECRET_7788") || !strings.Contains(string(inlineBytes), "[LOCK]BEARER_SUPER_SECRET_99[/LOCK]") {
		t.Fatalf("Gap 1 failed: expected unsealed inline locks, got:\n%s", string(inlineBytes))
	}
	unsealedPlan, _ := os.ReadFile(filepath.Join(unsealDir, "PLAN.md"))
	if !strings.Contains(string(unsealedPlan), "Margin floor is 72%.") {
		t.Fatalf("Gap 2 failed: expected unsealed refined lock in PLAN.md, got:\n%s", string(unsealedPlan))
	}
	migratedBytes, err := os.ReadFile(filepath.Join(unsealDir, "docs", "migrated.md"))
	if err != nil || !strings.Contains(string(migratedBytes), "SURVIVED_CROSS_MACHINE_SEQ_RENUMBER_4242") {
		t.Fatalf("Gap 3 failed: lockPath self-healing did not unseal migrated.md: err=%v body=%s", err, string(migratedBytes))
	}
}

func TestMaterialize_AutoDetectsSpaceFromManifest(t *testing.T) {
	ctx := context.Background()
	app, err := Open(ctx, Config{Network: "memory", DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	vaultDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(vaultDir, "Home.md"), []byte("# Vault Home\n\nLinked to [[Other]].\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Ingest(ctx, ingest.Request{Source: vaultDir, Repo: "my-obsidian-vault"}); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	// First materialize writes .nektar-materialize.json with space="my-obsidian-vault".
	if _, err := app.MaterializeOperatorCLI(ctx, MaterializeInput{
		Space:   "my-obsidian-vault",
		OutPath: vaultDir,
		Format:  "md",
		Force:   true,
	}); err != nil {
		t.Fatalf("initial materialize: %v", err)
	}
	// Subsequent materialize with Space="" MUST resolve "my-obsidian-vault" from the manifest, not CWD.
	res, err := app.MaterializeOperatorCLI(ctx, MaterializeInput{
		OutPath: vaultDir,
		Format:  "md",
	})
	if err != nil {
		t.Fatalf("auto-space materialize: %v", err)
	}
	if res.Space != "my-obsidian-vault" {
		t.Fatalf("expected auto-detected space my-obsidian-vault from manifest, got %q", res.Space)
	}
}

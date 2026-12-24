package service

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/archive"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

func TestSharePreviewScrubsSecretsKeepsPrivateNotesAndVerifiesOffline(t *testing.T) {
	ctx := context.Background()
	app, err := Open(ctx, Config{
		DataDir: t.TempDir(),
		Network: "memory",
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	// 1. Add an unrelated private L25 note and an L80 locked secret in the same project Space.
	_, err = app.Remember(ctx, "test", memengine.RememberInput{
		Shard: "project/payments",
		Path:  "memory/internal-roadmap.md",
		Text:  "Internal Q4 roadmap — must never appear in shared Proof Card.",
		Level: memengine.DefaultPrivateNoteLevel,
	})
	if err != nil {
		t.Fatalf("Remember private: %v", err)
	}
	_, err = app.Remember(ctx, "test", memengine.RememberInput{
		Shard: "project/payments",
		Path:  "memory/vault-seed.md",
		Text:  "SUPER_PRIVATE_VAULT_NOTE_ONLY_ME",
		Level: memengine.LockedNoteLevel,
	})
	if err != nil {
		t.Fatalf("Remember locked: %v", err)
	}

	// 2. Capture a completed coding session whose raw notes accidentally include a live Stripe key,
	//    a local username path, and an inline > [!LOCK] block.
	//    UpsertSessionCapsule must scrub the secret and [!LOCK] block BEFORE storing in unencrypted SQLite.
	fakeStripe := "sk_live_" + strings.Repeat("9aBcDeFg", 3)
	rawOutcomeWithSecret := "Deduplicated Stripe event.id before charging. Tested with STRIPE_LIVE_KEY=" + fakeStripe + "\n\n> [!LOCK]\n> Customer VIP merchant ID: merch_secret_999\n"
	err = app.Index.UpsertSessionCapsule(ctx, memindex.SessionCapsule{
		SessionID:        "sess-pay-fix",
		Client:           "claude",
		Space:            "project/payments",
		CWD:              "/Users/alice/payments",
		PromptGoal:       "Fix duplicate webhook retry charge in /Users/alice/payments/webhook.go",
		ResearchSteps:    []string{"webhook.go", "idempotency.go"},
		FilesModified:    []string{"webhook.go"},
		VerificationRuns: []string{"go test ./webhook/... (pass)"},
		OutcomeSummary:   rawOutcomeWithSecret,
		ToolCount:        5,
		SavedStepsEst:    4,
	})
	if err != nil {
		t.Fatalf("UpsertSessionCapsule: %v", err)
	}
	storedCap, err := app.Index.GetSessionCapsule(ctx, "sess-pay-fix")
	if err != nil {
		t.Fatalf("GetSessionCapsule: %v", err)
	}
	if strings.Contains(storedCap.OutcomeSummary, fakeStripe) || strings.Contains(storedCap.OutcomeSummary, "merch_secret_999") {
		t.Fatalf("CRITICAL: unencrypted session_capsules stored raw secret or [!LOCK]: %q", storedCap.OutcomeSummary)
	}

	// 3. Dry-run Share Preview on raw text (with inline [!LOCK], live key, and home path) + Space session:
	//    verifies "Shared" vs "KeptPrivate" without leaking plaintext secret.
	rawShareDoc := "# Fix duplicate webhook retry charge in /Users/alice/payments/webhook.go\n\n" + rawOutcomeWithSecret
	preview, err := app.Share(ctx, ShareRequest{
		Space:     "project/payments",
		SessionID: "sess-pay-fix",
		Text:      rawShareDoc,
		CWD:       "/Users/alice/payments",
		DryRun:    true,
	})
	if err != nil {
		t.Fatalf("Share(DryRun): %v", err)
	}
	if preview.SecretsScrubbed == 0 {
		t.Fatalf("expected secret detection in Share preview, got 0")
	}
	if preview.LockedBlocksKept < 2 {
		t.Fatalf("expected both inline [!LOCK] and Space L80 note counted in LockedBlocksKept, got %d", preview.LockedBlocksKept)
	}
	if preview.PrivateNotesKept < 1 {
		t.Fatalf("expected unrelated L25 note counted in PrivateNotesKept, got %d", preview.PrivateNotesKept)
	}
	if strings.Contains(preview.SanitizedMarkdown, fakeStripe) ||
		strings.Contains(preview.SanitizedMarkdown, "merch_secret_999") ||
		strings.Contains(preview.SanitizedMarkdown, "/Users/alice") {
		t.Fatalf("private data leaked into SanitizedMarkdown:\n%s", preview.SanitizedMarkdown)
	}

	// 4. Execute Share: produces a 1-click `#archive=` Proof Card URL whose decoded `.zip`
	//    verifies 100% offline via nektar-core/archive (same engine as browser verifycore.wasm)
	//    and contains ZERO bytes of private notes or secrets!
	shared, err := app.Share(ctx, ShareRequest{
		Space:          "project/payments",
		SessionID:      "sess-pay-fix",
		CWD:            "/Users/alice/payments",
		HarvestSecrets: true,
	})
	if err != nil {
		t.Fatalf("Share(live): %v", err)
	}
	if !strings.HasPrefix(shared.ProofCardURL, receipt.DefaultVerifyPortalURL+"#archive=") {
		t.Fatalf("expected 1-click #archive= Proof Card URL, got %q", shared.ProofCardURL)
	}

	decodedZip, err := receipt.DecodeProofCardArchiveFragment(shared.ProofCardURL)
	if err != nil {
		t.Fatalf("DecodeProofCardArchiveFragment: %v", err)
	}
	if strings.Contains(string(decodedZip), fakeStripe) ||
		strings.Contains(string(decodedZip), "merch_secret_999") ||
		strings.Contains(string(decodedZip), "Internal Q4 roadmap") ||
		strings.Contains(string(decodedZip), "SUPER_PRIVATE_VAULT") {
		t.Fatalf("CRITICAL: private note or secret leaked into shared archive bytes!")
	}

	rep, err := archive.VerifySpaceArchive(ctx, decodedZip, archive.ArchiveVerifyOptions{
		OfflineStructural: true,
	})
	if err != nil || rep == nil || !rep.OK || !rep.ManifestSigned {
		t.Fatalf("expected shared Proof Card archive to verify 100%% offline, got rep=%+v err=%v", rep, err)
	}

	cardHTML := RenderStandaloneProofCardHTML(shared)
	cardStr := string(cardHTML)
	if !strings.Contains(cardStr, `id="nektar-archive"`) || !strings.Contains(cardStr, "Als Erinnerung übernehmen") || strings.Contains(cardStr, fakeStripe) {
		t.Fatalf("unexpected standalone Proof Card HTML")
	}
	if strings.Contains(cardStr, "nektar.run/verify") {
		t.Fatalf("standalone Proof Card HTML must not link to removed nektar.run/verify URI")
	}
	extractedZip, ok := ExtractProofCardArchiveBytes(cardHTML)
	if !ok || len(extractedZip) == 0 {
		t.Fatalf("expected ExtractProofCardArchiveBytes to decode embedded signed .zip from .proof.html")
	}
	repHTML, err := archive.VerifySpaceArchive(ctx, extractedZip, archive.ArchiveVerifyOptions{
		OfflineStructural: true,
		RequireSignature:  true,
	})
	if err != nil || repHTML == nil || !repHTML.OK || !repHTML.ManifestSigned {
		t.Fatalf("expected embedded .zip from .proof.html to verify offline, got rep=%+v err=%v", repHTML, err)
	}

	// 5. Anti-Poisoning Share Guard: an unresolved `discarded` dead-end session MUST be blocked by default!
	if err := app.Index.UpsertSessionCapsule(ctx, memindex.SessionCapsule{
		SessionID:        "sess-broken-deadend",
		Client:           "claude",
		Space:            "project/payments",
		PromptGoal:       "Broken webhook attempt",
		VerificationRuns: []string{"go test ./webhook/... (fail)"},
		OutcomeSummary:   "Still failing.",
	}); err != nil {
		t.Fatalf("UpsertSessionCapsule deadend: %v", err)
	}
	if _, err := app.Share(ctx, ShareRequest{
		Space:     "project/payments",
		SessionID: "sess-broken-deadend",
	}); err == nil {
		t.Fatalf("expected Share to block unresolved discarded dead-end without AllowDraft")
	}
}

func TestAutoPromoteWritesZeroDirtyGitLatestProofCardWithFourQuestions(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	app, err := Open(ctx, Config{
		DataDir: filepath.Join(tmp, "data"),
		Network: "memory",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = app.Close() }()

	if err := app.CaptureSession(ctx, memindex.SessionCapsule{
		SessionID:        "sess-auto-card",
		Client:           "claude",
		Space:            "project/repo",
		CWD:              repoDir,
		PromptGoal:       "Fix race condition in worker pool",
		ResearchSteps:    []string{"Read internal/pool/worker.go"},
		FilesModified:    []string{"internal/pool/worker.go"},
		VerificationRuns: []string{"go test ./internal/pool/... (pass)"},
		OutcomeSummary:   "Protected channel close with sync.Once; tests pass.",
		ToolCount:        3,
	}); err != nil {
		t.Fatal(err)
	}

	res, promoted, err := app.AutoPromoteWorkIfEligible(ctx, "claude", "sess-auto-card")
	if err != nil || !promoted || res == nil {
		t.Fatalf("expected AutoPromoteWorkIfEligible to promote, got promoted=%v res=%+v err=%v", promoted, res, err)
	}
	wantDir := filepath.Join(repoDir, ".git", "nektar")
	if filepath.Dir(res.ProofCardPath) != wantDir || !strings.HasSuffix(res.ProofCardPath, ".proof.html") || strings.HasSuffix(res.ProofCardPath, "latest.proof.html") {
		t.Fatalf("expected immutable <hash>.proof.html inside %q, got %q", wantDir, res.ProofCardPath)
	}
	rawCard, err := os.ReadFile(res.ProofCardPath)
	if err != nil {
		t.Fatalf("read auto-generated latest.proof.html: %v", err)
	}
	htmlStr := string(rawCard)
	for _, want := range []string{
		"1. Angabe von Agent / Quelle",
		"2. Aus Nachweis belegt",
		"3. Beobachtet &amp; geprüft",
		"4. Zeitstempel",
		"Beobachtet:",
		"Erfasst:",
		"Bestätigt:",
		"internal/pool/worker.go",
	} {
		if !strings.Contains(htmlStr, want) {
			t.Fatalf("latest.proof.html missing 4-question proof element %q", want)
		}
	}
}

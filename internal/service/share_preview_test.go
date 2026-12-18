package service

import (
	"context"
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
	fakeStripe := "sk_live_" + strings.Repeat("9aBcDeFg", 3)
	err = app.Index.UpsertSessionCapsule(ctx, memindex.SessionCapsule{
		SessionID:        "sess-pay-fix",
		Client:           "claude",
		Space:            "project/payments",
		CWD:              "/Users/alice/payments",
		PromptGoal:       "Fix duplicate webhook retry charge in /Users/alice/payments/webhook.go",
		ResearchSteps:    []string{"webhook.go", "idempotency.go"},
		FilesModified:    []string{"webhook.go"},
		VerificationRuns: []string{"go test ./webhook/... (pass)"},
		OutcomeSummary: "Deduplicated Stripe event.id before charging. Tested with STRIPE_LIVE_KEY=" + fakeStripe + "\n\n> [!LOCK]\n> Customer VIP merchant ID: merch_secret_999\n",
		ToolCount:      5,
		SavedStepsEst:  4,
	})
	if err != nil {
		t.Fatalf("UpsertSessionCapsule: %v", err)
	}

	// 3. Dry-run Share Preview: verifies "Shared" vs "KeptPrivate" without leaking plaintext secret.
	preview, err := app.Share(ctx, ShareRequest{
		Space:     "project/payments",
		SessionID: "sess-pay-fix",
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

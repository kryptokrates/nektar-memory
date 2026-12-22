package service

import (
	"context"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/memengine"
)

func TestRememberAutoHarvestsForgottenSecretsAndExportFlatMarkdownRedactsLockedVault(t *testing.T) {
	ctx := context.Background()
	app, err := Open(ctx, Config{
		DataDir:  t.TempDir(),
		Network:  "memory",
		InMemory: true,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	// 1. Forgotten inline vendor token outside [!LOCK] MUST be vaulted into a Secret Door
	// before persisting to Working Memory or indexing in FTS5.
	secretTail := "ZzQq99887766554433221100XxYyWwVv"
	forgottenKey := "sk-" + "ant-api03-" + secretTail
	res, err := app.Remember(ctx, "claude-code", memengine.RememberInput{
		Shard: "proj",
		Path:  "notes/billing.md",
		Text:  "# Billing\n\nANTHROPIC_API_KEY=" + forgottenKey + "\nRetry webhooks with event.id.\n",
	})
	if err != nil {
		t.Fatalf("Remember: %v", err)
	}
	recalled, err := app.Recall(ctx, RecallOptions{
		Space:                "proj",
		Query:                "billing",
		AllowUnanchoredDraft: true,
		OwnerView:            true,
	})
	if err != nil || len(recalled) == 0 {
		t.Fatalf("Recall billing: len=%d err=%v", len(recalled), err)
	}
	if strings.Contains(recalled[0].Text, secretTail) || !strings.Contains(recalled[0].Text, "{{") {
		t.Fatalf("expected forgotten API key vaulted into Secret Door placeholder, got:\n%s", recalled[0].Text)
	}
	secretHits, err := app.Recall(ctx, RecallOptions{
		Space:                "proj",
		Query:                secretTail,
		AllowUnanchoredDraft: true,
		OwnerView:            true,
	})
	if err != nil || len(secretHits) != 0 {
		t.Fatalf("expected 0 FTS5 hits for raw forgotten secret tail (seq=%d), got %d", res.Seq, len(secretHits))
	}

	// 2. Direct Level=80 Locked Vault note MUST NOT leak via ExportFlatMarkdown.
	vaultSecret := "TOP-SECRET-VAULT-PASSPHRASE-998877"
	if _, err := app.Remember(ctx, "owner", memengine.RememberInput{
		Shard: "proj",
		Path:  "vault/recovery.md",
		Level: memengine.LockedNoteLevel,
		Text:  vaultSecret,
	}); err != nil {
		t.Fatalf("Remember Level=80: %v", err)
	}
	flatMD, err := app.ExportFlatMarkdown(ctx, "proj", "main")
	if err != nil {
		t.Fatalf("ExportFlatMarkdown: %v", err)
	}
	if strings.Contains(string(flatMD), vaultSecret) || strings.Contains(string(flatMD), forgottenKey) {
		t.Fatalf("CRITICAL: ExportFlatMarkdown leaked secret:\n%s", string(flatMD))
	}
}

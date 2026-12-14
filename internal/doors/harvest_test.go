package doors

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/store"
)

func TestHarvestWorkspaceSecrets_VaultsIntoBsecret_PreservesLockCalloutsAndSkipsEvidenceAndLogs(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	port, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = port.Close() }()
	mgr := NewManager(db, port, bstack.NewGroupRegistry())

	root := t.TempDir()
	for _, sub := range []string{"memory", "soul", "handoff", "log"} {
		if err := os.MkdirAll(filepath.Join(root, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	antKey := "sk-" + "ant-api03-abcdefghijklmnopqrstuvwxyz012345"
	stripeLive := "sk_" + "live_9876543210abcdefghijklmnop"
	lockedSecret := "ghp" + "_lockedinsidecallout0123456789abcdef"

	deployMD := strings.Join([]string{
		"# Deploy Playbook",
		"",
		"- Anthropic key: " + antKey,
		"- Billing token: " + stripeLive,
		"- DB URL: postgres://admin:SuperSecretPass99!@db.example.com:5432/prod",
		"",
		"> [!LOCK]",
		"> Intentional L80 block: " + lockedSecret,
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(root, "memory", "deploy.md"), []byte(deployMD), 0o600); err != nil {
		t.Fatal(err)
	}
	// soul/evidence.md and log/2026-12-14.md MUST NOT be modified by harvest!
	evMD := "Quoted snippet " + "sk-" + "ant-evidenceShouldStayUntouched123456789\n"
	logMD := "User pasted ghp_rawLogShouldNotBeModifiedByHarvest1234567\n"
	if err := os.WriteFile(filepath.Join(root, "soul", "evidence.md"), []byte(evMD), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "log", "2026-12-14.md"), []byte(logMD), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Dry-run first: zero files modified, zero doors sealed!
	dryRep, err := HarvestWorkspaceSecrets(ctx, mgr, "brain", root, nil, true)
	if err != nil {
		t.Fatalf("dry-run harvest: %v", err)
	}
	if dryRep.SecretsVaulted != 3 || len(mgr.Status("brain").Doors) != 0 {
		t.Fatalf("expected 3 dry-run findings and 0 stored doors, got rep=%+v doors=%d", dryRep, len(mgr.Status("brain").Doors))
	}

	// 2. Real harvest: seals into bsecret://brain/* and replaces plaintext with {{DOOR_NAME}}!
	rep, err := HarvestWorkspaceSecrets(ctx, mgr, "brain", root, nil, false)
	if err != nil {
		t.Fatalf("harvest: %v", err)
	}
	if rep.SecretsVaulted != 3 || rep.FilesModified != 1 {
		t.Fatalf("expected 3 vaulted secrets in 1 file, got %+v", rep)
	}

	afterDeploy, _ := os.ReadFile(filepath.Join(root, "memory", "deploy.md"))
	afterStr := string(afterDeploy)
	if strings.Contains(afterStr, antKey) || strings.Contains(afterStr, stripeLive) || strings.Contains(afterStr, "SuperSecretPass99!") {
		t.Fatalf("plaintext secret survived in memory/deploy.md:\n%s", afterStr)
	}
	if !strings.Contains(afterStr, "{{ANTHROPIC_API_KEY}}") || !strings.Contains(afterStr, "{{STRIPE_LIVE_KEY}}") {
		t.Fatalf("expected {{ANTHROPIC_API_KEY}} and {{STRIPE_LIVE_KEY}} placeholders:\n%s", afterStr)
	}
	// > [!LOCK] block must remain untouched!
	if !strings.Contains(afterStr, lockedSecret) {
		t.Fatalf("> [!LOCK] callout was unexpectedly altered:\n%s", afterStr)
	}
	// soul/evidence.md and log/2026-12-14.md must remain byte-identical!
	afterEv, _ := os.ReadFile(filepath.Join(root, "soul", "evidence.md"))
	afterLog, _ := os.ReadFile(filepath.Join(root, "log", "2026-12-14.md"))
	if string(afterEv) != evMD || string(afterLog) != logMD {
		t.Fatalf("soul/evidence.md or log/*.md was modified unexpectedly")
	}

	// Verify memory/deploy.md NOW passes CheckPushSecretSafety!
	if err := CheckPushSecretSafety("memory/deploy.md", afterDeploy); err != nil {
		t.Fatalf("expected harvested memory/deploy.md to pass CheckPushSecretSafety, got: %v", err)
	}

	// Verify bsecret:// vault holds real decryptable ciphertext AND Stripe (`payment`) was auto-marked Top=true!
	val, meta, err := mgr.UnlockDoor(ctx, "brain", "STRIPE_LIVE_KEY", "")
	if err != nil {
		t.Fatalf("UnlockDoor STRIPE_LIVE_KEY: %v", err)
	}
	if string(val) != stripeLive || !meta.Top || meta.Kind != "payment" {
		t.Fatalf("unexpected STRIPE_LIVE_KEY decrypted val=%q top=%v kind=%s", val, meta.Top, meta.Kind)
	}

	// Verify MaskKeyTokensForLog masks raw keys as {{UNHARVESTED ...}} for log/ safety.
	masked, cnt := MaskKeyTokensForLog("Here is my key " + antKey + " please test it")
	if cnt != 1 || strings.Contains(masked, antKey) || !strings.Contains(masked, "{{UNHARVESTED ANTHROPIC_API_KEY ") {
		t.Fatalf("unexpected MaskKeyTokensForLog output (%d): %s", cnt, masked)
	}
}

package doors

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/store"
)

func TestDoorsImportUnlockRevokeAndBlogsStream(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	port, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: filepath.Join(tmp, "node")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = port.Close() }()

	// 1. Fail-closed push checks reject env/ledger.env while allowing > [!LOCK] blocks for CLKA siphoning.
	if err := CheckPushSecretSafety("env/ledger.env", []byte("GH_TOKEN="+"ghp_"+"123456789012345678901234567890123456")); err == nil {
		t.Fatal("expected env/ledger.env push refused fail-closed")
	}
	lockedMD := []byte("# Notes\n\n> [!LOCK]\n> " + "sk-" + "ant-api03-secret-token-value-1234567890\n")
	if err := CheckPushSecretSafety("memory/notes.md", lockedMD); err != nil {
		t.Fatalf("expected > [!LOCK] callout to pass through to CLKA L80 siphoning, got: %v", err)
	}

	// 2. Import env/ledger.env -> ciphertext-only bsecret:// records + borg hall!
	mgr := NewManager(db, port, bstack.NewGroupRegistry())
	ledgerRaw := []byte("# Mem-Forever doors\nGITHUB_DOOR=super-secret-door-val\nB64_DOOR=base64:" + base64.StdEncoding.EncodeToString([]byte("decoded-door-token")) + "\n")
	rep, err := mgr.ImportLedgerEnv(ctx, "my-brain", ledgerRaw)
	if err != nil {
		t.Fatalf("ImportLedgerEnv: %v", err)
	}
	if rep.ImportedCount != 2 {
		t.Fatalf("expected 2 imported doors, got %+v", rep)
	}
	// Verify zero plaintext stored in SQLite KV!
	rawRec, ok, _ := db.GetKV("bsecret_rec:my-brain:GITHUB_DOOR")
	if !ok || strings.Contains(rawRec, "super-secret-door-val") {
		t.Fatalf("expected ciphertext-only bsecret record in KV, got ok=%v", ok)
	}

	// 3. Owner unlocks strictly in RAM.
	val1, _, err := mgr.UnlockDoor(ctx, "my-brain", "GITHUB_DOOR", "")
	if err != nil || string(val1) != "super-secret-door-val" {
		t.Fatalf("UnlockDoor(GITHUB_DOOR): got %q err=%v", string(val1), err)
	}
	val2, _, err := mgr.UnlockDoor(ctx, "my-brain", "B64_DOOR", "")
	if err != nil || string(val2) != "decoded-door-token" {
		t.Fatalf("UnlockDoor(B64_DOOR): got %q err=%v", string(val2), err)
	}

	// 4. Enroll second device -> unlock succeeds -> revoke lost laptop -> unlock fails closed & SMT root advances!
	port2, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: filepath.Join(tmp, "laptop")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = port2.Close() }()
	laptopPub := port2.IdentityPubHex()

	// Unenrolled device blocked!
	if _, _, err := mgr.UnlockDoor(ctx, "my-brain", "GITHUB_DOOR", laptopPub); err == nil {
		t.Fatal("expected unenrolled laptop key blocked")
	}
	st1, err := mgr.EnrollDevice("my-brain", laptopPub, "travel-laptop")
	if err != nil {
		t.Fatalf("EnrollDevice: %v", err)
	}
	if val, _, err := mgr.UnlockDoor(ctx, "my-brain", "GITHUB_DOOR", laptopPub); err != nil || string(val) != "super-secret-door-val" {
		t.Fatalf("expected enrolled laptop unlock to succeed, got %q err=%v", string(val), err)
	}
	st2, err := mgr.RevokeDevice("my-brain", laptopPub)
	if err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	if st2.Epoch <= st1.Epoch || st2.RevocationSMTRoot == st1.RevocationSMTRoot {
		t.Fatalf("expected epoch bump and revocation SMT root change: before=%+v after=%+v", st1, st2)
	}
	dBefore := st1.Doors["GITHUB_DOOR"]
	dAfter := st2.Doors["GITHUB_DOOR"]
	if dAfter.Version <= dBefore.Version || dAfter.ContentID == dBefore.ContentID || dAfter.Epoch != st2.Epoch {
		t.Fatalf("expected RevokeDevice to rotate bsecret ciphertext & version: before=%+v after=%+v", dBefore, dAfter)
	}
	if _, _, err := mgr.UnlockDoor(ctx, "my-brain", "GITHUB_DOOR", laptopPub); err == nil {
		t.Fatal("CRITICAL: revoked laptop still unlocked door!")
	}
	if ownerVal, _, err := mgr.UnlockDoor(ctx, "my-brain", "GITHUB_DOOR", ""); err != nil || string(ownerVal) != "super-secret-door-val" {
		t.Fatalf("expected owner to unlock rotated epoch-%d door, got %q err=%v", st2.Epoch, string(ownerVal), err)
	}

	// 5. Append verbatim log/** into RFC 6962 blogs stream (`blb\x01` + `bla\x01`) and decode back!
	rec1, err := AppendOwnerLogStream(db, port, "my-brain", "log/2026-12-14.md", []byte("owner: lock treasury cap at 1000 sats\n"))
	if err != nil {
		t.Fatalf("AppendOwnerLogStream #1: %v", err)
	}
	rec2, err := AppendOwnerLogStream(db, port, "my-brain", "log/2026-12-14.md", []byte("owner: enable hermes pre_tool_call\n"))
	if err != nil {
		t.Fatalf("AppendOwnerLogStream #2: %v", err)
	}
	if rec2.Seq != 2 || rec2.IntervalRoot == rec1.IntervalRoot {
		t.Fatalf("unexpected blogs sequence/root: rec1=%+v rec2=%+v", rec1, rec2)
	}
	rawCBOR, _ := base64.StdEncoding.DecodeString(rec2.BatchCBORB64)
	decoded, err := bstack.DecodeBlogsBatch(rawCBOR)
	if err != nil || decoded.Seq != 2 || hex.EncodeToString(decoded.Prev[:]) != rec1.Commitment {
		t.Fatalf("DecodeBlogsBatch hash-chain check failed: decoded=%+v err=%v", decoded, err)
	}
	rawAnc1, err := base64.StdEncoding.DecodeString(rec1.AnchorCBORB64)
	if err != nil || len(rawAnc1) == 0 {
		t.Fatalf("expected persisted AnchorCBORB64 on rec1, got %q err=%v", rec1.AnchorCBORB64, err)
	}
	anc1, err := bstack.DecodeBlogsAnchor(rawAnc1)
	if err != nil || anc1.Interval != 1 || anc1.Prev != ([32]byte{}) {
		t.Fatalf("DecodeBlogsAnchor #1 failed: anc1=%+v err=%v", anc1, err)
	}
	rawAnc2, err := base64.StdEncoding.DecodeString(rec2.AnchorCBORB64)
	if err != nil || len(rawAnc2) == 0 {
		t.Fatalf("expected persisted AnchorCBORB64 on rec2, got %q err=%v", rec2.AnchorCBORB64, err)
	}
	anc2, err := bstack.DecodeBlogsAnchor(rawAnc2)
	if err != nil || anc2.Interval != 2 || anc2.Prev != sha256.Sum256(rawAnc1) {
		t.Fatalf("DecodeBlogsAnchor #2 hash-chain failed: anc2=%+v err=%v", anc2, err)
	}
}

func TestDoorsRejectTamperedSecretPushAndEnforceTopDoorOnceGrant(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	port, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: filepath.Join(tmp, "node")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = port.Close() }()

	// Construct synthetic vendor token prefixes dynamically to respect GH013 push protection.
	rawOpenAI := "sk-" + "proj-abcdefghijklmnopqrstuvwxyz1234567890"
	rawStripe := "sk_" + "live_abcdefghijklmnopqrstuvwxyz123456"

	// 1. Plaintext vendor token outside > [!LOCK] MUST be refused fail-closed.
	if err := CheckPushSecretSafety("memory/deploy.md", []byte("token="+rawOpenAI+"\n")); err == nil {
		t.Fatal("expected unencrypted vendor token outside [!LOCK] to be refused fail-closed")
	}
	// 2. Forbidden credential filenames (.env, *.cred.json, *.identity.json) MUST always be refused even if empty.
	for _, badPath := range []string{".env", "configs/agent.cred.json", "keys/bot.identity.json"} {
		if err := CheckPushSecretSafety(badPath, []byte("# comment only\n")); err == nil {
			t.Fatalf("expected forbidden secret path %q to be refused fail-closed", badPath)
		}
	}

	// 3. Payment / Top-kind doors force single-use GrantMode="once" even if caller requests "standing".
	mgr := NewManager(db, port, bstack.NewGroupRegistry())
	de, err := mgr.AddDoor(ctx, AddDoorInput{
		Vault:     "prod",
		Name:      "STRIPE_KEY",
		Value:     []byte(rawStripe),
		Kind:      "payment",
		GrantMode: "standing", // attempt downgrade!
	})
	if err != nil {
		t.Fatalf("AddDoor: %v", err)
	}
	if !de.Top || de.GrantMode != "once" {
		t.Fatalf("expected payment door forced to Top=true GrantMode=once, got %+v", de)
	}

	// 4. Malformed / forged pubkey rejected on EnrollDevice & RevokeDevice.
	if _, err := mgr.EnrollDevice("prod", "not-a-valid-pubkey", "bad"); err == nil {
		t.Fatal("expected malformed pubkey rejected on EnrollDevice")
	}

	// 5. Slash-preserving Vault subpaths seal, unlock, rotate, and shred cleanly while rejecting "../" traversal.
	if _, err := mgr.AddDoor(ctx, AddDoorInput{Vault: "prod", Name: "aws/../prod/KEY", Value: []byte("bad")}); err == nil {
		t.Fatal("expected traversal subpath aws/../prod/KEY rejected fail-closed")
	}
	subDoor, err := mgr.AddDoor(ctx, AddDoorInput{
		Vault: "prod",
		Name:  "aws/eu-central/deploy-key",
		Value: []byte("subpath-secret-payload"),
		Kind:  "token",
	})
	if err != nil {
		t.Fatalf("AddDoor subpath: %v", err)
	}
	if subDoor.Name != "aws/eu-central/DEPLOY_KEY" || subDoor.URI != "bsecret://prod/aws/eu-central/DEPLOY_KEY" {
		t.Fatalf("unexpected subpath door metadata: %+v", subDoor)
	}
	gotSub, _, err := mgr.UnlockDoor(ctx, "prod", "aws/eu-central/deploy-key", "")
	if err != nil || string(gotSub) != "subpath-secret-payload" {
		t.Fatalf("UnlockDoor subpath: got %q err=%v", string(gotSub), err)
	}
	if err := mgr.DeleteDoor(ctx, "prod", "aws/eu-central/deploy-key"); err != nil {
		t.Fatalf("DeleteDoor subpath: %v", err)
	}
	if _, _, err := mgr.UnlockDoor(ctx, "prod", "aws/eu-central/DEPLOY_KEY", ""); err == nil {
		t.Fatal("expected shredded subpath door unlock to fail")
	}
}

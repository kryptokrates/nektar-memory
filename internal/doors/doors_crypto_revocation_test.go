package doors

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lightwebinc/borg/borgrec"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/store"
)

func TestDoorsRevokedDeviceCryptographicallyCannotUnwrapRotatedEpoch(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	db, err := store.Open(filepath.Join(tmp, "doors.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	port, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: filepath.Join(tmp, "owner-node")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = port.Close() })

	devKeyA, err := bstack.LoadOrCreateLocalDeviceKey(filepath.Join(tmp, "device-a"))
	if err != nil {
		t.Fatal(err)
	}
	devKeyB, err := bstack.LoadOrCreateLocalDeviceKey(filepath.Join(tmp, "device-b"))
	if err != nil {
		t.Fatal(err)
	}
	if devKeyA.PubHex() == devKeyB.PubHex() {
		t.Fatal("distinct device directories produced identical device keys")
	}

	mgr := NewManagerWithDeviceKey(db, port, bstack.NewGroupRegistry(), devKeyA)
	secretPlain := "vault-prod-db-password-998877"
	verifyMarker := "curl -sf https://internal.example/health-marker-secret"
	if _, err := mgr.AddDoor(ctx, AddDoorInput{
		Vault:       "ops",
		Name:        "PROD_DB_PASS",
		Value:       []byte(secretPlain),
		Door:        "postgres",
		Kind:        "password",
		VerifyCmd:   verifyMarker,
		RecoverHint: "rotate in AWS RDS console",
	}); err != nil {
		t.Fatalf("AddDoor: %v", err)
	}

	// 1. F-06 Verification: HallState in SQLite __revocations__ MUST be sealed at Level 80 (Vault) with zero plaintext Data.
	hallFrags, err := db.ListFragments(doorsHallShard)
	if err != nil || len(hallFrags) == 0 {
		t.Fatalf("ListFragments(__revocations__): len=%d err=%v", len(hallFrags), err)
	}
	latestFrag := hallFrags[len(hallFrags)-1]
	if latestFrag.Level != 80 || len(latestFrag.Data) != 0 || len(latestFrag.Ciphertext) == 0 {
		t.Fatalf("F-06 regression: expected Level=80 encrypted HallState with empty Data, got Level=%d len(Data)=%d len(Ciphertext)=%d",
			latestFrag.Level, len(latestFrag.Data), len(latestFrag.Ciphertext))
	}
	if strings.Contains(string(latestFrag.Ciphertext), verifyMarker) || strings.Contains(string(latestFrag.Ciphertext), "PROD_DB_PASS") {
		t.Fatal("F-06 regression: HallState ciphertext leaked plaintext VerifyCmd or door name")
	}

	// 2. Enroll Device B at Epoch 1 -> both Device A and Device B cryptographically unwrap Epoch 1 via groupseal!
	st1, err := mgr.EnrollDevice("ops", devKeyB.PubHex(), "compromised-laptop")
	if err != nil {
		t.Fatalf("EnrollDevice(devKeyB): %v", err)
	}
	var origin1 [borgrec.OriginLen]byte
	var group1 [16]byte
	var commit1 [32]byte
	ob, _ := hex.DecodeString(st1.OriginHex)
	gb, _ := hex.DecodeString(st1.GroupHex)
	cb1, _ := hex.DecodeString(st1.EpochKeyCommitment)
	copy(origin1[:], ob)
	copy(group1[:], gb)
	copy(commit1[:], cb1)
	if origin1 == ([borgrec.OriginLen]byte{}) {
		t.Fatal("expected non-zero Frozen Borg v2 36-byte Origin")
	}

	epoch1KeyB, err := devKeyB.UnwrapEpochKey(st1.Hall, origin1, group1, st1.Epoch, commit1, st1.EpochWraps)
	if err != nil {
		t.Fatalf("expected active Device B to unwrap Epoch 1 key via groupseal: %v", err)
	}
	rawRec1B64, ok, _ := db.GetKV("bsecret_rec:ops:PROD_DB_PASS")
	if !ok {
		t.Fatal("missing bsecret_rec:ops:PROD_DB_PASS")
	}
	rawRec1, _ := base64.StdEncoding.DecodeString(rawRec1B64)
	rec1, err := bstack.DecodeBsecretRecord(rawRec1)
	if err != nil || rec1.Origin != origin1 {
		t.Fatalf("DecodeBsecretRecord epoch 1 (Borg v2 Origin key 20): origin=%x want=%x err=%v", rec1.Origin, origin1, err)
	}
	pl1, err := bstack.OpenBsecretAsMember(rec1, rec1.Inline, epoch1KeyB)
	if err != nil || string(pl1.Value) != secretPlain {
		t.Fatalf("expected active Device B to decrypt Epoch 1 record, got %v", err)
	}

	// 3. F-03 Verification: Revoke Device B -> rotates to Epoch 2 with fresh random key wrapped ONLY to Device A!
	st2, err := mgr.RevokeDevice("ops", devKeyB.PubHex())
	if err != nil {
		t.Fatalf("RevokeDevice(devKeyB): %v", err)
	}
	if st2.Epoch != 2 {
		t.Fatalf("expected Epoch 2 after revocation, got %d", st2.Epoch)
	}
	var commit2 [32]byte
	cb2, _ := hex.DecodeString(st2.EpochKeyCommitment)
	copy(commit2[:], cb2)

	rawRec2B64, _, _ := db.GetKV("bsecret_rec:ops:PROD_DB_PASS")
	rawRec2, _ := base64.StdEncoding.DecodeString(rawRec2B64)
	rec2, err := bstack.DecodeBsecretRecord(rawRec2)
	if err != nil || rec2.Epoch != 2 {
		t.Fatalf("expected Epoch 2 BsecretRecord, got rec=%+v err=%v", rec2, err)
	}

	// Device B MUST fail to unwrap Epoch 2 groupseal envelope!
	if _, err := devKeyB.UnwrapEpochKey(st2.Hall, origin1, group1, st2.Epoch, commit2, st2.EpochWraps); err == nil {
		t.Fatal("F-03 SECURITY FAILURE: revoked Device B unwrapped Epoch 2 groupseal envelope!")
	}
	// Device B holding old Epoch 1 symmetric key MUST fail to open Epoch 2 record!
	if _, err := bstack.OpenBsecretAsMember(rec2, rec2.Inline, epoch1KeyB); err == nil {
		t.Fatal("F-03 SECURITY FAILURE: old Epoch 1 key decrypted rotated Epoch 2 record!")
	}
	// Even if Device B stole the shared workspace ownerWallet seed, OpenBsecretAsOwner MUST fail because rec2.Self is bound to Device A's non-seed key!
	if _, err := bstack.OpenBsecretAsOwner(ctx, port.WalletInterface(), rec2, rec2.Inline); err == nil {
		t.Fatal("F-03 SECURITY FAILURE: shared workspace ownerWallet unwrapped rec2.Self bypassing device revocation!")
	}
	// A manager running on Device B (sharing db and port/ownerWallet, but holding devKeyB!) MUST fail even if it bypasses callerPubHex!
	mgrOnCompromisedLaptopB := NewManagerWithDeviceKey(db, port, bstack.NewGroupRegistry(), devKeyB)
	if _, _, err := mgrOnCompromisedLaptopB.UnlockDoor(ctx, "ops", "PROD_DB_PASS", ""); err == nil {
		t.Fatal("F-03 SECURITY FAILURE: compromised laptop B sharing ownerWallet unlocked Epoch 2 door without Device A's non-seed key!")
	}

	// Meanwhile, legitimate Device A unlocks Epoch 2 cleanly in RAM!
	gotPlain, _, err := mgr.UnlockDoor(ctx, "ops", "PROD_DB_PASS", "")
	if err != nil || string(gotPlain) != secretPlain {
		t.Fatalf("expected active Device A to unlock rotated Epoch 2 door, got %q err=%v", string(gotPlain), err)
	}
}

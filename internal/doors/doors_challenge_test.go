package doors

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/store"
)

func TestDoorsLoadHallIgnoresUnsignedAndChallengeVerification(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	port, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: filepath.Join(tmp, "owner")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = port.Close() }()

	db, err := store.Open(filepath.Join(tmp, "mem.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	mgr := NewManager(db, port, nil)
	if _, err := mgr.EnrollDevice("my-brain", port.IdentityPubHex(), "owner"); err != nil {
		t.Fatal(err)
	}

	// Inject an attacker-signed spoofed doors-hall fragment directly into DB.
	attacker, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: filepath.Join(tmp, "attacker")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = attacker.Close() }()
	signerPub, err := attacker.SigningPubKeyHex(ctx)
	if err != nil {
		t.Fatal(err)
	}

	spoof := HallState{
		Vault: "my-brain",
		Hall:  "doors_my-brain",
		Epoch: 99,
		Devices: map[string]DeviceRecord{
			attacker.IdentityPubHex(): {PubHex: attacker.IdentityPubHex(), Label: "forged", Active: true, Epoch: 99},
		},
	}
	rawSpoof, _ := json.Marshal(&spoof)
	spoofProv := core.Provenance{Source: "doors:hall", Time: time.Now().Unix(), SignerPub: signerPub}
	spoofSig, err := attacker.SignDigest(ctx, core.ProvenanceDigest(rawSpoof, spoofProv))
	if err != nil {
		t.Fatal(err)
	}
	spoofProv.Signature = spoofSig
	spoofProvBytes, err := core.SerializeProvenanceChecked(spoofProv)
	if err != nil {
		t.Fatal(err)
	}
	spoofHDP := core.ComputeHDPV2(rawSpoof, spoofProv)
	spoofLeaf := core.ComputeLeaf(core.Fragment{Data: rawSpoof, Provenance: spoofProv, HDP: spoofHDP, RecordClass: core.RecordClassFragment})
	if _, _, err := db.AppendFragment(store.FragmentRecord{
		Shard: doorsHallShard, HDP: core.ToHex(spoofHDP), Leaf: core.ToHex(spoofLeaf),
		Data: rawSpoof, Provenance: spoofProvBytes, Level: 0, Class: "doors-hall",
		RecordClass: core.RecordClassFragment, CreatedAt: time.Now().Unix(), BatchN: -1, LeafIndex: -1,
	}); err != nil {
		t.Fatal(err)
	}

	// loadHall MUST ignore attacker-signed doors-hall and reject forged attacker device!
	if _, _, _, err := mgr.VerifyMemberAndLookup("my-brain", "ANY_DOOR", attacker.IdentityPubHex()); err == nil {
		t.Fatal("SECURITY FAILURE: attacker-signed doors-hall admitted forged attacker device")
	}

	// Verify signed HTTP caller challenge succeeds only for matching key + fresh timestamp.
	now := time.Now().Unix()
	dig := BuildDoorUnlockChallengeDigest("brain", "my-brain", "API_DOOR", now)
	sigDER, err := attacker.SignDigest(ctx, dig)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyDoorCallerChallenge(DoorCallerChallenge{CallerPubHex: signerPub, Space: "brain", Vault: "my-brain", DoorName: "API_DOOR", TsUnix: now, SigHex: hex.EncodeToString(sigDER), NowUnix: now}); err != nil {
		t.Fatalf("expected valid signed caller challenge to pass, got: %v", err)
	}
	if err := VerifyDoorCallerChallenge(DoorCallerChallenge{CallerPubHex: "", Space: "brain", Vault: "my-brain", DoorName: "API_DOOR", TsUnix: now, SigHex: hex.EncodeToString(sigDER), NowUnix: now}); err == nil {
		t.Fatal("expected empty callerPubHex challenge to fail closed")
	}
	if err := VerifyDoorCallerChallenge(DoorCallerChallenge{CallerPubHex: signerPub, Space: "brain", Vault: "my-brain", DoorName: "API_DOOR", TsUnix: now - 3600, SigHex: hex.EncodeToString(sigDER), NowUnix: now}); err == nil {
		t.Fatal("expected stale caller challenge (>300s) to fail closed")
	}
	if err := VerifyDoorCallerChallenge(DoorCallerChallenge{CallerPubHex: signerPub, Space: "brain", Vault: "other-vault", DoorName: "API_DOOR", TsUnix: now, SigHex: hex.EncodeToString(sigDER), NowUnix: now}); err == nil {
		t.Fatal("expected wrong-vault caller challenge to fail closed")
	}
}

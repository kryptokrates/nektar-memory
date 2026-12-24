package service

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/ipc"
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/signer"
	"github.com/kryptokrates/nektar-core/store"
)

type realSignerBackend struct {
	port  *chain.Port
	lat   *lattice.Manager
	memDB *store.DB
}

func (b *realSignerBackend) IdentityPubHex() string {
	return b.port.IdentityPubHex()
}

func (b *realSignerBackend) SigningPubKeyHex(ctx context.Context) (string, error) {
	pub, err := b.port.SigningPubKey(ctx)
	if err != nil || pub == nil {
		return b.port.IdentityPubHex(), err
	}
	return hex.EncodeToString(pub.Compressed()), nil
}

func (b *realSignerBackend) SignDigest(ctx context.Context, digest32 []byte) (string, string, error) {
	sig, err := b.port.SignDigest(ctx, digest32)
	if err != nil {
		return "", "", err
	}
	pub, _ := b.SigningPubKeyHex(ctx)
	return hex.EncodeToString(sig), pub, nil
}

func (b *realSignerBackend) MintKeyRing(ctx context.Context, req lattice.KeyRingRequest, allowLockedVault bool) (*lattice.KeyRing, error) {
	req.AllowOwnerVaultInternal = allowLockedVault
	return b.lat.IssueKeyRing(ctx, req, func(d []byte) (string, string, error) {
		return b.SignDigest(ctx, d)
	})
}

func (b *realSignerBackend) SealFragment(ctx context.Context, in lattice.GGMSealInput) (*lattice.SealedEnvelope, error) {
	env, ck, err := b.lat.SealFragmentGGM(ctx, in)
	core.Zero32Array(&ck)
	return env, err
}

func (b *realSignerBackend) ComputeTierHMAC(ctx context.Context, shard string, epoch uint64, level int, plaintext []byte) (string, error) {
	return b.lat.ComputeTierContentHMAC(ctx, shard, epoch, level, plaintext)
}

func (b *realSignerBackend) BuildManifest(ctx context.Context, shard string, epoch uint64) (*lattice.Manifest, error) {
	return b.lat.BuildManifestGGM(ctx, shard, epoch)
}

func (b *realSignerBackend) UnlockLockedVaultItem(ctx context.Context, shard string, seq int64) ([]byte, error) {
	if b.memDB == nil {
		return nil, fmt.Errorf("fragment store unavailable")
	}
	rec, err := b.memDB.GetFragment(shard, seq)
	if err != nil {
		return nil, err
	}
	var env lattice.SealedEnvelope
	if err := json.Unmarshal(rec.KeyedMeta, &env); err != nil {
		return nil, err
	}
	return b.lat.OpenFragmentGGMForOwner(ctx, &env)
}

// TestEndToEndKeylessSignerIsolation proves arXiv:2506.13246 §7 runtime process isolation:
// a keyless nektar-memory App (Port == nil, HasMasterKey() == false, no tier-80 seeds)
// writes Public (0), Working Memory (25), and blind-deposited Locked Vault (80) fragments
// via a real signer.Broker over peer-authenticated OS IPC, recalls 0 & 25 purely from its
// bounded KeyRing, cannot decrypt 80, and unsigned tier-80 MintKeyRing / Unlock return 403.
func TestEndToEndKeylessSignerIsolation(t *testing.T) {
	ctx := context.Background()
	opPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	opPubHex := opPriv.PubKey().ToDERHex()

	port, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = port.Close() }()

	lat := lattice.NewManager(port.DeriveLatticeRoot)
	lat.AttachTwoPartyECDH(port.DeriveLatticeRootWithCounterparty, port.DefaultLatticeCounterpartyPub)

	backend := &realSignerBackend{port: port, lat: lat}
	seal, err := signer.NewOSKeySealProvider(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	broker, err := signer.NewBroker(signer.Config{
		Backend:        backend,
		Seal:           seal,
		OperatorPubHex: opPubHex,
	})
	if err != nil {
		t.Fatal(err)
	}

	var pol ipc.PeerPolicy
	var ep string
	if runtime.GOOS == "windows" {
		sid, sErr := ipc.CurrentUserSID()
		if sErr != nil {
			t.Fatal(sErr)
		}
		pol.AllowedSIDs = []string{sid}
		ep = fmt.Sprintf(`\\.\pipe\nektar-e2e-signer-%d`, time.Now().UnixNano())
	} else {
		ep = t.TempDir() + "/signer.sock"
	}
	ln, err := ipc.Listen(ep, pol)
	if err != nil {
		t.Fatal(err)
	}
	srv := ipc.NewHTTPServer(pol, broker.Handler())
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close(); _ = ln.Close() }()

	app, err := Open(ctx, Config{
		Network:        "memory",
		InMemory:       true,
		CustodyMode:    string(memengine.CustodyKeylessBroker),
		SignerEndpoint: ep,
	})
	if err != nil {
		t.Fatalf("Open keyless App: %v", err)
	}
	defer func() { _ = app.Close() }()
	backend.memDB = app.DB

	if app.Port != nil {
		t.Fatal("SECURITY FAILURE: keyless App must have nil Port")
	}
	if app.Engine.HasMasterKey() {
		t.Fatal("SECURITY FAILURE: keyless App must report HasMasterKey() == false")
	}
	if app.Engine.CustodyMode() != memengine.CustodyKeylessBroker {
		t.Fatalf("expected keyless-broker mode, got %q", app.Engine.CustodyMode())
	}
	kr := app.Engine.ActiveKeyRing()
	if kr == nil {
		t.Fatal("keyless App missing active KeyRing")
	}
	for _, g := range kr.Scope.Grants {
		for _, tier := range g.AllowedTiers {
			if tier >= 80 {
				t.Fatalf("SECURITY FAILURE: active KeyRing carries Locked Vault tier %d", tier)
			}
		}
	}

	// Write Public (0), Working Memory (25), and blind-deposited Locked Vault (80).
	if _, err := app.Engine.Remember(ctx, memengine.RememberInput{
		Shard: "default", Path: "public.md", Text: "public-note-alpha", Level: 0, Public: true,
	}); err != nil {
		t.Fatalf("Remember Public: %v", err)
	}
	if _, err := app.Engine.Remember(ctx, memengine.RememberInput{
		Shard: "default", Path: "working.md", Text: "working-memory-beta", Level: 25,
	}); err != nil {
		t.Fatalf("Remember Working Memory: %v", err)
	}
	lvRes, err := app.Engine.Remember(ctx, memengine.RememberInput{
		Shard: "default", Path: "vault.md", Text: "locked-vault-gamma", Level: 80,
	})
	if err != nil {
		t.Fatalf("Remember Locked Vault blind deposit: %v", err)
	}

	lvFrag, err := app.DB.GetFragment("default", lvRes.Seq)
	if err != nil {
		t.Fatal(err)
	}
	if len(lvFrag.Data) != 0 || len(lvFrag.Ciphertext) == 0 || lvFrag.LatticeEpoch == 0 {
		t.Fatalf("Locked Vault fragment must be ciphertext-only at rest (data=%d ct=%d epoch=%d)", len(lvFrag.Data), len(lvFrag.Ciphertext), lvFrag.LatticeEpoch)
	}

	// Recall returns Public (0) + Working Memory (25), NEVER Locked Vault (80).
	recalled, err := app.Engine.Recall(ctx, memengine.RecallInput{
		Shard:                "default",
		Principal:            policy.Principal{Type: "Agent", ID: "owner", Level: 100},
		AllowUnanchoredDraft: true,
		Limit:                20,
	})
	if err != nil {
		t.Fatalf("Recall keyless: %v", err)
	}
	var gotTexts []string
	for _, rf := range recalled {
		gotTexts = append(gotTexts, rf.Text)
		if strings.Contains(rf.Text, "locked-vault-gamma") || rf.Level >= 80 {
			t.Fatalf("SECURITY FAILURE: keyless Recall leaked Locked Vault fragment: %+v", rf)
		}
	}
	joined := strings.Join(gotTexts, "\n")
	if !strings.Contains(joined, "public-note-alpha") || !strings.Contains(joined, "working-memory-beta") {
		t.Fatalf("keyless Recall missing Public or Working Memory fragments: %q", joined)
	}

	// Direct cryptographic proof: bounded KeyRing cannot open the Locked Vault envelope.
	var lvEnv lattice.SealedEnvelope
	if err := json.Unmarshal(lvFrag.KeyedMeta, &lvEnv); err != nil {
		t.Fatal(err)
	}
	if man, mErr := lat.BuildManifestGGM(ctx, lvEnv.Shard, lvEnv.Epoch); mErr == nil {
		_, ok, _ := lattice.OpenWithKeyRing(&lvEnv, kr, map[string]*lattice.Manifest{
			lattice.ManifestEpochKey(lvEnv.Shard, lvEnv.Epoch): man,
			lvEnv.Shard: man,
		})
		if ok {
			t.Fatal("SECURITY FAILURE: bounded KeyRing decrypted Locked Vault envelope!")
		}
	}

	// Signer HTTP gate checks over the real Named Pipe.
	cli := ipc.DialHTTPClient(ep, 3*time.Second)
	post := func(path string, body any) (int, map[string]any) {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://nektar-signer"+path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		resp, dErr := cli.Do(req)
		if dErr != nil {
			t.Fatal(dErr)
		}
		defer func() { _ = resp.Body.Close() }()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	lvReq := lattice.KeyRingRequest{
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
		Grants:    []lattice.KeyRingGrantRequest{{Shard: "default", AllowedTiers: []int{80}, MinEpoch: 0, MaxEpoch: 64}},
	}
	if code, _ := post("/signer/v1/mint-keyring", signer.MintKeyRingRequest{Request: lvReq}); code != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: unsigned tier-80 mint returned %d, want 403", code)
	}
	if code, _ := post("/signer/v1/unlock-locked-vault", signer.UnlockItemRequest{Shard: "default", Seq: lvRes.Seq, Nonce: "u-deny"}); code != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: unsigned unlock returned %d, want 403", code)
	}

	// Cold-operator-signed tier-80 MintKeyRing and UnlockLockedVaultItem succeed.
	mintSig, err := opPriv.Sign(signer.MintLockedVaultApprovalDigest(lvReq, "m-ok"))
	if err != nil {
		t.Fatal(err)
	}
	if code, out := post("/signer/v1/mint-keyring", signer.MintKeyRingRequest{
		Request: lvReq, Nonce: "m-ok", OperatorSigHex: hex.EncodeToString(mintSig.Serialize()),
	}); code != http.StatusOK || out["ok"] != true {
		t.Fatalf("expected 200 for cold-signed tier-80 mint, got %d (%v)", code, out)
	}

	unlockSig, err := opPriv.Sign(signer.UnlockItemApprovalDigest("default", lvRes.Seq, "u-ok"))
	if err != nil {
		t.Fatal(err)
	}
	code, unlockOut := post("/signer/v1/unlock-locked-vault", signer.UnlockItemRequest{
		Shard: "default", Seq: lvRes.Seq, Nonce: "u-ok", OperatorSigHex: hex.EncodeToString(unlockSig.Serialize()),
	})
	if code != http.StatusOK || unlockOut["ok"] != true {
		t.Fatalf("expected 200 for cold-signed unlock, got %d (%v)", code, unlockOut)
	}
	ptBytes, _ := hex.DecodeString(fmt.Sprint(unlockOut["plaintextHex"]))
	if string(ptBytes) != "locked-vault-gamma" {
		t.Fatalf("unexpected unlocked plaintext: %q", string(ptBytes))
	}
}

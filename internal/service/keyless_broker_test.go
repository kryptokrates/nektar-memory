package service

import (
	"context"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/kryptokrates/nektar-core/ipc"
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/signer"
)

type testSignerBackend struct{}

func (testSignerBackend) IdentityPubHex() string                         { return "0201" }
func (testSignerBackend) SigningPubKeyHex(context.Context) (string, error) { return "0201", nil }
func (testSignerBackend) SignDigest(context.Context, []byte) (string, string, error) {
	return "aa", "0201", nil
}
func (testSignerBackend) MintKeyRing(_ context.Context, req lattice.KeyRingRequest, _ bool) (*lattice.KeyRing, error) {
	return &lattice.KeyRing{
		IssuerPubHex: "0201",
		Scope: lattice.KeyRingScope{
			ExpiresAt: req.ExpiresAt,
			Grants: []lattice.ClearanceGrantScope{{
				Shard:        "default",
				AllowedTiers: []int{0, 25},
				MinEpoch:     0,
				MaxEpoch:     64,
			}},
		},
	}, nil
}
func (testSignerBackend) UnlockLockedVaultItem(context.Context, string, int64) ([]byte, error) {
	return nil, nil
}
func (testSignerBackend) SealFragment(_ context.Context, in lattice.GGMSealInput) (*lattice.SealedEnvelope, error) {
	return &lattice.SealedEnvelope{Shard: in.Shard, Level: in.Level, Epoch: 1, Domain: in.Domain}, nil
}
func (testSignerBackend) ComputeTierHMAC(context.Context, string, uint64, int, []byte) (string, error) {
	return "0000000000000000000000000000000000000000000000000000000000000000", nil
}
func (testSignerBackend) BuildManifest(_ context.Context, shard string, epoch uint64) (*lattice.Manifest, error) {
	return &lattice.Manifest{Shard: shard, Epoch: epoch}, nil
}

func TestOpenKeylessBrokerModeHoldsNoMasterKey(t *testing.T) {
	b, err := signer.NewBroker(signer.Config{Backend: testSignerBackend{}})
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
		ep = fmt.Sprintf(`\\.\pipe\nektar-mem-keyless-test-%d`, time.Now().UnixNano())
	} else {
		ep = t.TempDir() + "/signer.sock"
	}
	ln, err := ipc.Listen(ep, pol)
	if err != nil {
		t.Fatal(err)
	}
	srv := ipc.NewHTTPServer(pol, b.Handler())
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close(); _ = ln.Close() }()

	app, err := Open(context.Background(), Config{
		Network:        "memory",
		InMemory:       true,
		CustodyMode:    string(memengine.CustodyKeylessBroker),
		SignerEndpoint: ep,
	})
	if err != nil {
		t.Fatalf("Open keyless-broker: %v", err)
	}
	defer func() { _ = app.Close() }()

	if app.Port != nil {
		t.Fatal("keyless-broker App must have nil Port (zero in-process wallet custody)")
	}
	if app.Engine.HasMasterKey() {
		t.Fatal("keyless-broker Engine must report HasMasterKey() == false")
	}
	if app.Engine.CustodyMode() != memengine.CustodyKeylessBroker {
		t.Fatalf("expected CustodyKeylessBroker, got %q", app.Engine.CustodyMode())
	}
}

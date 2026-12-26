package fraglaw

import (
	"context"
	"testing"
	"time"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

func TestOpenFragmentWithKeyRingTierCheckAndRevokedInlineKeyRingBlocked(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	port, err := chain.Open(ctx, chain.Config{Network: "memory"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = port.Close() })
	objStore, err := bstack.NewFileObjectStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	eng, err := memengine.New(db, port, bstack.NewGroupRegistry(), objStore, memengine.Config{})
	if err != nil {
		t.Fatal(err)
	}
	idx, err := memindex.New(db)
	if err != nil {
		t.Fatal(err)
	}
	env := Env{DB: db, Port: port, Engine: eng, Index: idx}

	pubRes, err := eng.Remember(ctx, memengine.RememberInput{Shard: "alpha", Text: "Public note safe to export.", Public: true})
	if err != nil {
		t.Fatal(err)
	}
	ctxRes, err := eng.Remember(ctx, memengine.RememberInput{
		Shard: "alpha",
		Level: memengine.DefaultPrivateNoteLevel,
		Text:  "Private Context note.",
	})
	if err != nil {
		t.Fatal(err)
	}

	kr, err := IssueScopedBrainKeyRing(ctx, env, ScopedBrainKeyRingInput{
		Space:      "alpha",
		PublicOnly: true,
	}, true, "pub-only-test")
	if err != nil {
		t.Fatalf("IssueScopedBrainKeyRing: %v", err)
	}
	_, allowedTiers, err := ValidateBrainKeyRingGrant(kr, "alpha")
	if err != nil {
		t.Fatalf("ValidateBrainKeyRingGrant: %v", err)
	}
	sess := lattice.NewKeyRingSession(kr, nil)
	if sess == nil {
		t.Fatal("NewKeyRingSession returned nil")
	}

	pubRec, err := db.GetFragment("alpha", pubRes.Seq)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := OpenFragmentWithKeyRing(pubRec, sess, allowedTiers); !ok {
		t.Fatal("expected Public fragment to open cleanly under PublicOnly KeyRing")
	}

	ctxRec, err := db.GetFragment("alpha", ctxRes.Seq)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := OpenFragmentWithKeyRing(ctxRec, sess, allowedTiers); ok {
		t.Fatalf("SECURITY FAILURE: OpenFragmentWithKeyRing opened Context fragment under PublicOnly tier set (level=%d public=%v epoch=%d keyedMeta=%d allowedTiers=%v)", ctxRec.Level, ctxRec.Public, ctxRec.LatticeEpoch, len(ctxRec.KeyedMeta), allowedTiers)
	}
	tamperedRec := ctxRec
	tamperedRec.Level = 0
	if _, ok := OpenFragmentWithKeyRing(tamperedRec, sess, allowedTiers); ok {
		t.Fatal("SECURITY FAILURE: OpenFragmentWithKeyRing opened Context KeyedMeta after SQLite Level downgrade to 0")
	}

	// Revoke KeyRing in fragstore and verify SimulateView blocks inline req.KeyRing replay too!
	if _, ok := fragstore.MarkKeyRingRevoked(ctx, db, kr.ClearanceRoot, time.Now().Unix()); !ok {
		t.Fatal("expected MarkKeyRingRevoked to mark issued keyring revoked")
	}
	simOut, err := SimulateView(ctx, env, ViewAsRequest{
		Space:      "alpha",
		ViewerKind: "keyring",
		KeyRing:    kr,
	})
	if err != nil {
		t.Fatalf("SimulateView(revoked KeyRing): %v", err)
	}
	if simOut.VisibleCount != 0 || len(simOut.Fragments) == 0 || simOut.Fragments[0].SealReason != "Revoked Clearance KeyRing (ERR_CREDENTIAL_REVOKED)" {
		t.Fatalf("SECURITY FAILURE: expected revoked inline KeyRing blocked with VisibleCount=0, got %+v", simOut)
	}
}

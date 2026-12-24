package fraglaw

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
)

func TestInspectFragmentExplorerMultiParentBacklinksAndReceipts(t *testing.T) {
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

	p1, err := eng.Remember(ctx, memengine.RememberInput{Shard: "alpha", Text: "Parent one", Public: true})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := eng.Remember(ctx, memengine.RememberInput{Shard: "alpha", Text: "Parent two", Public: true})
	if err != nil {
		t.Fatal(err)
	}
	p3, err := eng.Remember(ctx, memengine.RememberInput{Shard: "alpha", Text: "Soon-forgotten parent", Public: true})
	if err != nil {
		t.Fatal(err)
	}
	mid, err := eng.Remember(ctx, memengine.RememberInput{
		Shard: "alpha", Text: "Merged insight", Public: true,
		Refines: []core.RefinementEdge{
			{Kind: core.RefinementRefines, TargetShard: "alpha", TargetSeq: p1.Seq, TargetHDP: p1.HDP, TargetLeaf: p1.Leaf},
			{Kind: core.RefinementCorroborates, TargetShard: "alpha", TargetSeq: p2.Seq, TargetHDP: p2.HDP, TargetLeaf: p2.Leaf},
			{Kind: core.RefinementDerivedFrom, TargetShard: "alpha", TargetSeq: p3.Seq, TargetHDP: p3.HDP, TargetLeaf: p3.Leaf, Reason: "forgotten-test"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Forget(ctx, "alpha", p3.Seq); err != nil {
		t.Fatal(err)
	}
	child, err := eng.Remember(ctx, memengine.RememberInput{
		Shard: "alpha", Text: "Contradicting note", Public: true,
		Refines: []core.RefinementEdge{
			{Kind: core.RefinementContradicts, TargetShard: "alpha", TargetSeq: mid.Seq, TargetHDP: mid.HDP, TargetLeaf: mid.Leaf},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	rcpRaw, _ := json.Marshal(map[string]any{
		"receiptHash":   "abc123receipt",
		"token":         "nektarr1.sample",
		"groundingTier": "verified",
		"fragmentRefs":  []map[string]any{{"shard": "alpha", "seq": mid.Seq}},
	})
	if err := db.RunRepoTx(func(rt *store.RepoTx) error {
		_, _, aErr := rt.AppendFragment(store.FragmentRecord{
			Shard: memengine.ReceiptsShard, HDP: core.ToHex(core.DSHA256(rcpRaw)), Leaf: core.ToHex(core.DSHA256(append([]byte("leaf:"), rcpRaw...))),
			MPERoot: core.ToHex(core.Zero32Bytes()), Data: rcpRaw, Provenance: []byte("{}"), Public: true, BatchN: -1, LeafIndex: -1,
		})
		return aErr
	}); err != nil {
		t.Fatal(err)
	}

	rep, err := InspectFragmentLineage(ctx, Env{DB: db, Engine: eng}, "alpha", mid.Seq)
	if err != nil {
		t.Fatalf("InspectFragmentLineage: %v", err)
	}
	if rep.Root == nil || rep.Root.Seq != mid.Seq || rep.Root.HDP != mid.HDP {
		t.Fatalf("unexpected Root: %+v", rep.Root)
	}
	// Multi-parent BFS must return ALL 3 ancestors (p1, p2, and forgotten p3).
	if len(rep.Ancestors) != 3 {
		t.Fatalf("expected 3 ancestors (multi-parent + forgotten), got %+v", rep.Ancestors)
	}
	sawForgotten := false
	for _, a := range rep.Ancestors {
		if a.Seq == p3.Seq && a.Forgotten {
			sawForgotten = true
		}
	}
	if !sawForgotten {
		t.Fatalf("expected forgotten ancestor #%d to be marked Forgotten=true, got %+v", p3.Seq, rep.Ancestors)
	}
	if !buildExploreNode(Env{DB: db, Engine: eng}, "alpha", 999, false).Dangling {
		t.Fatal("expected missing ref alpha#999 to be marked Dangling=true")
	}
	// Incoming descendant must show contradicted_by child.
	if len(rep.Descendants) != 1 || rep.Descendants[0].Seq != child.Seq || rep.Descendants[0].Relation != "contradicted_by" {
		t.Fatalf("expected 1 contradicted_by descendant seq=%d, got %+v", child.Seq, rep.Descendants)
	}
	// Cited-by receipt must match mid.
	if len(rep.Receipts) != 1 || rep.Receipts[0].ReceiptHash != "abc123receipt" {
		t.Fatalf("expected 1 cited-by receipt, got %+v", rep.Receipts)
	}
}

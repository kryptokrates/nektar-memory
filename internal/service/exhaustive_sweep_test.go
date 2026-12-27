package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-memory/internal/ingest"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

func TestEpistemicStrata_IngestPrimaryVsAgentNotesAndSupersedeGuard(t *testing.T) {
	ctx := context.Background()
	app, err := Open(ctx, Config{
		Network:  "memory",
		InMemory: true,
		DataDir:  t.TempDir(),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	const space = "enterprise-legal"
	ingestDir := t.TempDir()
	contractPath := filepath.Join(ingestDir, "contract-01.md")
	contractBody := "# Master Service Agreement 01\n\nSection 7 (Liability): Liability for indirect damages is capped at 1,000,000 EUR.\n"
	if err := os.WriteFile(contractPath, []byte(contractBody), 0o600); err != nil {
		t.Fatalf("WriteFile contract: %v", err)
	}

	// 1. Ingest document -> must record owner_asserted ("primary") immediately.
	ingRes, err := app.Ingest(ctx, ingest.Request{
		Source: ingestDir,
		Repo:   space,
	})
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if ingRes == nil {
		t.Fatal("expected non-nil ingest result")
	}

	frags, err := app.DB.ListFragments(space)
	if err != nil || len(frags) == 0 {
		t.Fatalf("ListFragments: err=%v len=%d", err, len(frags))
	}
	var contractSeq int64
	for _, f := range frags {
		if strings.Contains(f.Path, "contract-01.md") {
			contractSeq = f.Seq
			break
		}
	}
	if contractSeq == 0 {
		t.Fatalf("ingested contract-01.md fragment not found in %+v", frags)
	}
	if basis, _, ok := app.Index.GetNoteEpistemicBasis(ctx, space, contractSeq); !ok || basis != memindex.EpistemicOwnerAsserted {
		t.Fatalf("expected ingested contract to record owner_asserted basis, got ok=%v basis=%q", ok, basis)
	}
	if !app.IsPrimarySourceFragment(ctx, space, contractSeq) {
		t.Fatalf("expected contract #%d to be classified as primary source", contractSeq)
	}

	// 2. Owner also writes a primary note; Claude writes an agent thought; SaveRuledOut writes a verified decision.
	ownerRes, err := app.Remember(ctx, "owner", memengine.RememberInput{
		Shard: space,
		Path:  "contracts/contract-02.md",
		Text:  "# Master Service Agreement 02\n\nSection 9 (Liability): Unlimited liability for willful misconduct.\n",
	})
	if err != nil {
		t.Fatalf("Remember owner: %v", err)
	}

	agentUnlinked, err := app.Remember(ctx, "mcp:claude", memengine.RememberInput{
		Shard: space,
		Text:  "Agent memo: I think contract 01 might waive all liability caps in Germany.",
	})
	if err != nil {
		t.Fatalf("Remember agentUnlinked: %v", err)
	}

	if _, err := app.SaveRuledOut(ctx, "mcp:claude", RuledOutInput{
		Space:      space,
		Rejected:   "Ignoring liability caps below 500k EUR",
		Reason:     "Legal audit requires checking every cap regardless of threshold",
		UseInstead: "Report every cap verbatim",
	}); err != nil {
		t.Fatalf("SaveRuledOut: %v", err)
	}

	// 3. Immutable Primary-Source Protection: AI agent cannot overwrite, supersede, or forget primary contracts.
	if _, err := app.Remember(ctx, "mcp:claude", memengine.RememberInput{
		Shard:      space,
		Text:       "Overwritten contract text by AI!",
		Supersedes: contractSeq,
	}); !errors.Is(err, ErrBrainProvenanceRejected) {
		t.Fatalf("expected ErrBrainProvenanceRejected when mcp:claude supersedes ingested contract, got %v", err)
	}
	if _, err := app.Supersede(ctx, "mcp:claude", space, ownerRes.Seq, "Mutated owner contract", "agent rewrite"); !errors.Is(err, ErrBrainProvenanceRejected) {
		t.Fatalf("expected ErrBrainProvenanceRejected when mcp:claude calls Supersede on owner contract, got %v", err)
	}
	if err := app.EnforcePrimarySourceMutationGuard(ctx, "mcp:claude", space, contractSeq, "forget"); !errors.Is(err, ErrBrainProvenanceRejected) {
		t.Fatalf("expected ErrBrainProvenanceRejected when mcp:claude attempts to forget primary contract, got %v", err)
	}

	// 4. AI agent CAN link marginalia via Refines (derived_from) without mutating the primary source.
	contractRec, err := app.DB.GetFragment(space, contractSeq)
	if err != nil {
		t.Fatalf("GetFragment contract: %v", err)
	}
	agentAnnot, err := app.Remember(ctx, "mcp:claude", memengine.RememberInput{
		Shard: space,
		Text:  "Review note on MSA 01: Section 7 caps indirect damages at 1M EUR; check carve-outs.",
		Refines: []core.RefinementEdge{{
			Kind:        core.RefinementDerivedFrom,
			TargetShard: space,
			TargetSeq:   contractSeq,
			TargetHDP:   contractRec.HDP,
			TargetLeaf:  contractRec.Leaf,
			Reason:      "liability clause analysis",
		}},
	})
	if err != nil {
		t.Fatalf("Remember linked agent annotation: %v", err)
	}

	// 5. Focused recall with Stratum="primary" returns ONLY primary documents (zero agent memos, zero ruled_out cards).
	primaryHits, err := app.Recall(ctx, RecallOptions{
		ClientID: "mcp:codex",
		Space:    space,
		Query:    "Liability Master Service Agreement",
		Stratum:  memindex.StratumPrimary,
		Limit:    10,
	})
	if err != nil {
		t.Fatalf("Recall(primary): %v", err)
	}
	if len(primaryHits) != 2 {
		t.Fatalf("expected exactly 2 primary fragments in Stratum=primary recall, got %d (%+v)", len(primaryHits), primaryHits)
	}
	for _, h := range primaryHits {
		if h.Seq == agentUnlinked.Seq || h.Seq == agentAnnot.Seq {
			t.Fatalf("agent fragment #%d leaked into Stratum=primary recall!", h.Seq)
		}
	}

	// Without IncludeAnnotations, primary items stay 100% free of agent thoughts.
	cleanMeta := app.EnrichRecallItemsWithOptions(ctx, primaryHits, false)
	for _, m := range cleanMeta {
		if m.Stratum != memindex.StratumPrimary {
			t.Fatalf("expected Stratum=primary, got %q on #%d", m.Stratum, m.Seq)
		}
		if len(m.Annotations) != 0 {
			t.Fatalf("expected 0 annotations when includeAnnotations=false, got %d", len(m.Annotations))
		}
	}

	// With IncludeAnnotations=true, linked agent marginalia attaches cleanly under Annotations[].
	withAnnot := app.EnrichRecallItemsWithOptions(ctx, primaryHits, true)
	foundAnnot := false
	for _, m := range withAnnot {
		if m.Seq == contractSeq {
			if len(m.Annotations) != 1 || m.Annotations[0].Seq != agentAnnot.Seq || m.Annotations[0].Stratum != memindex.StratumAgent {
				t.Fatalf("expected 1 agent annotation (#%d) on contract #%d, got %+v", agentAnnot.Seq, contractSeq, m.Annotations)
			}
			foundAnnot = true
		}
	}
	if !foundAnnot {
		t.Fatalf("contract #%d missing from enriched primary hits", contractSeq)
	}
}

func TestExhaustiveRecall_100ContractsZeroOmissionCursorAndPartitions(t *testing.T) {
	ctx := context.Background()
	app, err := Open(ctx, Config{
		Network:  "memory",
		InMemory: true,
		DataDir:  t.TempDir(),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	const space = "contracts-100"
	expectedPrimarySeqs := make(map[int64]string, 100)

	// Commit 100 primary contracts:
	// - 1..15: explicit "Haftungsklausel"
	// - 16..25: synonym "Freistellung und Schadensersatz" (no "Haftungsklausel")
	// - 26..100: standard SLA / delivery clauses
	for i := 1; i <= 100; i++ {
		var clause string
		switch {
		case i <= 15:
			clause = fmt.Sprintf("Paragraf 8 Haftungsklausel: Die Haftung im Vertrag %03d ist auf 500.000 EUR begrenzt.", i)
		case i <= 25:
			clause = fmt.Sprintf("Paragraf 8 Freistellung und Schadensersatz: Lieferant %03d haftet unbegrenzt bei Vorsatz.", i)
		default:
			clause = fmt.Sprintf("Paragraf 4 Leistungsbeschreibung: Standard-Wartungsvertrag Nummer %03d ohne Sonderklausel.", i)
		}
		text := fmt.Sprintf("# Unternehmensvertrag %03d\n\n%s\n", i, clause)
		res, rErr := app.Remember(ctx, "ingest", memengine.RememberInput{
			Shard: space,
			Path:  fmt.Sprintf("vertraege/vertrag-%03d.md", i),
			Text:  text,
		})
		if rErr != nil {
			t.Fatalf("Remember contract %d: %v", i, rErr)
		}
		expectedPrimarySeqs[res.Seq] = text
	}

	// Mix in 20 noisy AI agent notes containing the exact search keyword "Haftungsklausel".
	for j := 1; j <= 20; j++ {
		if _, err := app.Remember(ctx, "mcp:hermes", memengine.RememberInput{
			Shard: space,
			Text:  fmt.Sprintf("AI-Notiz %02d zur Haftungsklausel: Vermutlich unkritisch, spaeter pruefen.", j),
		}); err != nil {
			t.Fatalf("Remember agent noise %d: %v", j, err)
		}
	}

	// A. Full cursor sweep over Stratum="primary": must return 100/100 primary contracts, 0 agent notes, untruncated.
	var (
		cursor     string
		seenSeqs   = make(map[int64]bool, 100)
		prevSeq    int64
		pinnedDig  string
		pageCount  int
	)
	for {
		page, pErr := app.RecallExhaustive(ctx, RecallOptions{
			ClientID:  "mcp:claude",
			Space:     space,
			Stratum:   memindex.StratumPrimary,
			Mode:      "exhaustive",
			Cursor:    cursor,
			Limit:     14,
			PageBytes: 2048,
		})
		if pErr != nil {
			t.Fatalf("RecallExhaustive page %d: %v", pageCount, pErr)
		}
		pageCount++
		if pinnedDig == "" {
			pinnedDig = page.Sweep.SetDigest
		} else if page.Sweep.SetDigest != pinnedDig {
			t.Fatalf("SetDigest drifted mid-sweep: %q vs %q", pinnedDig, page.Sweep.SetDigest)
		}
		if page.Sweep.TotalActive != 100 {
			t.Fatalf("expected TotalActive=100, got %d", page.Sweep.TotalActive)
		}
		for _, n := range page.Notes {
			if n.Stratum != memindex.StratumPrimary {
				t.Fatalf("non-primary stratum %q leaked into primary exhaustive sweep (#%d)", n.Stratum, n.Seq)
			}
			wantText, ok := expectedPrimarySeqs[n.Seq]
			if !ok {
				t.Fatalf("unexpected fragment #%d in primary sweep", n.Seq)
			}
			if n.Text != wantText {
				t.Fatalf("fragment #%d text mutated or truncated: got %q, want %q", n.Seq, n.Text, wantText)
			}
			if n.Seq <= prevSeq {
				t.Fatalf("non-monotonic Seq order: %d after %d", n.Seq, prevSeq)
			}
			prevSeq = n.Seq
			seenSeqs[n.Seq] = true
		}
		if page.Sweep.Complete {
			if page.Sweep.NextCursor != "" || page.Sweep.Remaining != 0 || page.Sweep.EnumeratedSoFar != 100 {
				t.Fatalf("unexpected terminal sweep summary: %+v", page.Sweep)
			}
			break
		}
		if page.Sweep.NextCursor == "" {
			t.Fatal("incomplete sweep missing NextCursor")
		}
		cursor = page.Sweep.NextCursor
		if pageCount > 110 {
			t.Fatal("cursor pagination did not terminate")
		}
	}
	if len(seenSeqs) != 100 {
		t.Fatalf("expected 100 unique primary contracts, got %d", len(seenSeqs))
	}

	// B. Lexical pre-screen ("Haftungsklausel") must return 15 full matches AND 85 UnmatchedRefs (exposing synonym contracts 16..25!).
	lexPage, err := app.RecallExhaustive(ctx, RecallOptions{
		ClientID:  "mcp:claude",
		Space:     space,
		Stratum:   memindex.StratumPrimary,
		Mode:      "exhaustive",
		Query:     "Haftungsklausel",
		Limit:     50,
		PageBytes: 64 * 1024,
	})
	if err != nil {
		t.Fatalf("RecallExhaustive lexical pre-screen: %v", err)
	}
	if lexPage.Sweep.MatchedTotal != 15 || lexPage.Count != 15 {
		t.Fatalf("expected 15 lexical matches for Haftungsklausel (0 agent notes), got matched=%d count=%d", lexPage.Sweep.MatchedTotal, lexPage.Count)
	}
	if lexPage.Sweep.UnmatchedTotal != 85 || len(lexPage.Sweep.UnmatchedRefs) != 85 {
		t.Fatalf("expected 85 UnmatchedRefs so synonym contracts are never silently dropped, got %d (%d)", lexPage.Sweep.UnmatchedTotal, len(lexPage.Sweep.UnmatchedRefs))
	}
	synonymExposed := 0
	for _, u := range lexPage.Sweep.UnmatchedRefs {
		if strings.Contains(u.Path, "vertrag-016.md") || strings.Contains(u.Path, "vertrag-025.md") {
			synonymExposed++
		}
	}
	if synonymExposed != 2 {
		t.Fatalf("expected synonym Freistellung contracts 016 & 025 in UnmatchedRefs inventory, saw %d", synonymExposed)
	}

	// C. Deterministic 4-way subagent partitioning ("1/4".."4/4"): disjoint union == 100, identical global SetDigest.
	partSeen := make(map[int64]int, 100)
	for k := 1; k <= 4; k++ {
		partSpec := fmt.Sprintf("%d/4", k)
		pRes, pErr := app.RecallExhaustive(ctx, RecallOptions{
			ClientID:  fmt.Sprintf("mcp:worker-%d", k),
			Space:     space,
			Stratum:   memindex.StratumPrimary,
			Mode:      "exhaustive",
			Partition: partSpec,
			Limit:     50,
			PageBytes: 64 * 1024,
		})
		if pErr != nil {
			t.Fatalf("RecallExhaustive partition %s: %v", partSpec, pErr)
		}
		if pRes.Sweep.SetDigest != pinnedDig {
			t.Fatalf("partition %s SetDigest %q != global SetDigest %q", partSpec, pRes.Sweep.SetDigest, pinnedDig)
		}
		if pRes.Sweep.PartitionTotal != 25 || !pRes.Sweep.Complete || pRes.Count != 25 {
			t.Fatalf("expected 25 complete contracts in partition %s, got %+v", partSpec, pRes.Sweep)
		}
		for _, n := range pRes.Notes {
			if prevWorker, dup := partSeen[n.Seq]; dup {
				t.Fatalf("contract #%d duplicated across partition %d and %d", n.Seq, prevWorker, k)
			}
			partSeen[n.Seq] = k
		}
	}
	if len(partSeen) != 100 {
		t.Fatalf("expected 4 partitions to cover 100/100 primary contracts, covered %d", len(partSeen))
	}
}

func TestGroundedAnswer_SweepScopeRejectsPartialReadAndAgentCitation(t *testing.T) {
	ctx := context.Background()
	app, err := Open(ctx, Config{
		Network:  "memory",
		InMemory: true,
		DataDir:  t.TempDir(),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	const space = "audit-proof-100"
	var firstContractSeq int64
	const firstContractClaim = "Liability in Contract 001 is capped at 250,000 EUR."

	for i := 1; i <= 100; i++ {
		body := fmt.Sprintf("Contract %03d: Standard terms apply without liability cap exceptions.", i)
		if i == 1 {
			body = firstContractClaim
		}
		res, rErr := app.Remember(ctx, "ingest", memengine.RememberInput{
			Shard: space,
			Path:  fmt.Sprintf("contracts/c-%03d.md", i),
			Text:  body,
		})
		if rErr != nil {
			t.Fatalf("Remember contract %d: %v", i, rErr)
		}
		if i == 1 {
			firstContractSeq = res.Seq
		}
	}

	const agentNoteText = "Agent guess: Contract 001 has zero liability cap."
	agentNote, err := app.Remember(ctx, "mcp:claude", memengine.RememberInput{
		Shard: space,
		Text:  agentNoteText,
	})
	if err != nil {
		t.Fatalf("Remember agentNote: %v", err)
	}

	// 1. Partial read (only 30 of 100 contracts read via exhaustive mode) -> must refuse to mint nektarr1.* proof!
	firstPage, err := app.RecallExhaustive(ctx, RecallOptions{
		ClientID:  "mcp:claude",
		Space:     space,
		Stratum:   memindex.StratumPrimary,
		Mode:      "exhaustive",
		Limit:     30,
		PageBytes: 64 * 1024,
	})
	if err != nil {
		t.Fatalf("RecallExhaustive partial: %v", err)
	}
	if firstPage.Count != 30 || firstPage.Sweep.Complete {
		t.Fatalf("expected partial page of 30, got count=%d complete=%v", firstPage.Count, firstPage.Sweep.Complete)
	}
	setDigest := firstPage.Sweep.SetDigest

	partialOut, err := app.GroundedAnswerWithSweep(ctx, GroundedAnswerWithSweepRequest{
		ClientID:             "mcp:claude",
		AllowUnanchoredDraft: true,
		Claims: []receipt.Claim{{
			Text:  firstContractClaim,
			Cites: []receipt.FragmentRef{{Shard: space, Seq: firstContractSeq}},
		}},
		SweepScope: &SweepScopeInput{
			Space:     space,
			Stratum:   memindex.StratumPrimary,
			SetDigest: setDigest,
		},
	})
	if err != nil {
		t.Fatalf("GroundedAnswerWithSweep partial returned unexpected error: %v", err)
	}
	partialMap, ok := partialOut.(map[string]any)
	if !ok {
		t.Fatalf("expected incomplete_sweep refusal map, got %T (%+v)", partialOut, partialOut)
	}
	if partialMap["receiptStatus"] != "incomplete_sweep" || partialMap["ungrounded"] != true {
		t.Fatalf("expected incomplete_sweep ungrounded response, got %+v", partialMap)
	}
	unreadRefs, _ := partialMap["unreadRefs"].([]ExhaustiveFragmentRef)
	if len(unreadRefs) != 70 {
		t.Fatalf("expected exactly 70 unreadRefs, got %d", len(unreadRefs))
	}

	// 2. Finish reading the remaining 70 contracts via cursor pagination.
	cur := firstPage.Sweep.NextCursor
	for cur != "" {
		pg, pErr := app.RecallExhaustive(ctx, RecallOptions{
			ClientID:  "mcp:claude",
			Space:     space,
			Stratum:   memindex.StratumPrimary,
			Mode:      "exhaustive",
			Cursor:    cur,
			Limit:     40,
			PageBytes: 64 * 1024,
		})
		if pErr != nil {
			t.Fatalf("RecallExhaustive finish: %v", pErr)
		}
		cur = pg.Sweep.NextCursor
	}

	// 3. Citing an AI agent thought inside a primary-source completeness audit must fail closed!
	_, err = app.GroundedAnswerWithSweep(ctx, GroundedAnswerWithSweepRequest{
		ClientID:             "mcp:claude",
		AllowUnanchoredDraft: true,
		Claims: []receipt.Claim{{
			Text:  agentNoteText,
			Cites: []receipt.FragmentRef{{Shard: space, Seq: agentNote.Seq}},
		}},
		SweepScope: &SweepScopeInput{
			Space:     space,
			Stratum:   memindex.StratumPrimary,
			SetDigest: setDigest,
		},
	})
	if err == nil || !strings.Contains(err.Error(), "epistemic_stratum_mismatch") {
		t.Fatalf("expected epistemic_stratum_mismatch when citing agent thought in primary audit, got %v", err)
	}

	// 4. Valid 100/100 primary-source audit mints a signed nektarr1.* receipt with CBOR-bound SweepCoverageProof!
	validOut, err := app.GroundedAnswerWithSweep(ctx, GroundedAnswerWithSweepRequest{
		ClientID:             "mcp:claude",
		AllowUnanchoredDraft: true,
		Claims: []receipt.Claim{{
			Text:  firstContractClaim,
			Cites: []receipt.FragmentRef{{Shard: space, Seq: firstContractSeq}},
		}},
		SweepScope: &SweepScopeInput{
			Space:     space,
			Stratum:   memindex.StratumPrimary,
			SetDigest: setDigest,
		},
	})
	if err != nil {
		t.Fatalf("GroundedAnswerWithSweep valid: %v", err)
	}
	gaRes, ok := validOut.(*memengine.GroundedAnswerResult)
	if !ok {
		t.Fatalf("expected *memengine.GroundedAnswerResult, got %T", validOut)
	}
	if gaRes.Ungrounded || !strings.HasPrefix(gaRes.ReceiptToken, "nektarr1.") {
		t.Fatalf("expected signed nektarr1.* receipt token, got ungrounded=%v token=%q reason=%q", gaRes.Ungrounded, gaRes.ReceiptToken, gaRes.UngroundedReason)
	}
	if gaRes.SweepCoverage == nil || !gaRes.SweepCoverage.Complete || gaRes.SweepCoverage.TotalActive != 100 || gaRes.SweepCoverage.VerifiedRead != 100 {
		t.Fatalf("unexpected SweepCoverage on GroundedAnswerResult: %+v", gaRes.SweepCoverage)
	}

	// Verify offline CBOR round-trip & cryptographic signature over SweepCoverageProof!
	ver, err := app.Engine.VerifyReceipt(ctx, gaRes.ReceiptToken)
	if err != nil {
		t.Fatalf("VerifyReceipt: %v", err)
	}
	if !ver.OK {
		t.Fatalf("VerifyReceipt failed: %s", ver.Reason)
	}
	if ver.SweepCoverage == nil || ver.SweepCoverage.SetDigest != setDigest || ver.SweepCoverage.TotalActive != 100 || ver.SweepCoverage.VerifiedRead != 100 || ver.SweepCoverage.Stratum != memindex.StratumPrimary || !ver.SweepCoverage.Complete {
		t.Fatalf("SweepCoverage did not round-trip through signed nektarr1.* CBOR receipt: %+v", ver.SweepCoverage)
	}

	// 5. Adding contract #101 invalidates the old SetDigest and marks #101 unread until swept.
	if _, err := app.Remember(ctx, "ingest", memengine.RememberInput{
		Shard: space,
		Path:  "contracts/c-101.md",
		Text:  "Contract 101: Late addendum added after initial audit.",
	}); err != nil {
		t.Fatalf("Remember contract 101: %v", err)
	}
	if _, err := app.GroundedAnswerWithSweep(ctx, GroundedAnswerWithSweepRequest{
		ClientID:             "mcp:claude",
		AllowUnanchoredDraft: true,
		Claims: []receipt.Claim{{
			Text:  firstContractClaim,
			Cites: []receipt.FragmentRef{{Shard: space, Seq: firstContractSeq}},
		}},
		SweepScope: &SweepScopeInput{
			Space:     space,
			Stratum:   memindex.StratumPrimary,
			SetDigest: setDigest,
		},
	}); err == nil || !strings.Contains(err.Error(), "no longer matches active Space snapshot") {
		t.Fatalf("expected stale setDigest mismatch error after adding contract 101, got %v", err)
	}
}

package service

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/kryptokrates/nektar-memory/internal/sweeps"
)

type (
	ExhaustiveFragmentRef    = sweeps.ExhaustiveFragmentRef
	SweepPageSummary         = sweeps.SweepPageSummary
	SweepScopeInput          = sweeps.SweepScopeInput
	SweepCoverageCheckResult = sweeps.SweepCoverageCheckResult
)

// ExhaustiveRecallResult is returned by RecallExhaustive (`recall` with `mode="exhaustive"`).
type ExhaustiveRecallResult struct {
	Count int              `json:"count"`
	Notes []RecallItemMeta `json:"notes"`
	Sweep SweepPageSummary `json:"sweep"`
}

func isActiveBranchCandidate(rec store.FragmentRecord, bf branchMainFilter, opts RecallOptions) bool {
	if rec.Seq <= 0 || rec.Forgotten || (!opts.IncludeLocked && !opts.OwnerView && rec.Level >= memengine.LockedNoteLevel) {
		return false
	}
	if opts.AnchoredOnly && rec.BatchN < 0 {
		return false
	}
	if supSeq := bf.superseded[rec.Seq]; supSeq > 0 {
		if !bf.hasTree || len(bf.ancestrySeqs) == 0 || bf.ancestrySeqs[supSeq] {
			return false
		}
	}
	if bf.hasTree && len(bf.ancestrySeqs) > 0 && !bf.ancestrySeqs[rec.Seq] {
		return false
	}
	return checkFragmentDomainAndTime(rec, opts, nil)
}

func buildRecalledFromRecord(sh string, rec store.FragmentRecord, plain []byte) memengine.RecalledFragment {
	var refines []core.RefinementEdge
	if len(rec.Provenance) > 0 {
		if prov, pErr := core.ParseProvenance(rec.Provenance); pErr == nil {
			refines = prov.Refines
		}
	}
	return memengine.RecalledFragment{
		Shard: sh, Seq: rec.Seq, Path: rec.Path, CommitHash: rec.CommitHash,
		Text: string(plain), HDP: rec.HDP, Leaf: rec.Leaf, Level: rec.Level,
		Class: rec.Class, Public: rec.Public, LatticeEpoch: rec.LatticeEpoch,
		Refines: refines, AnchorTxID: rec.AnchorTxID, Tainted: rec.Tainted, CreatedAt: rec.CreatedAt,
	}
}

type spaceSweepAccumulator struct {
	branchNorm   string
	wantStratum  string
	opts         RecallOptions
	principal    guard.Principal
	pinnedMaxSeq int64
	rawFrags     []memengine.RecalledFragment
	recByKey     map[string]store.FragmentRecord
	stratumByKey map[string]string
	addedAfter   int
}

func (a *App) collectOneSpaceActiveEntries(ctx context.Context, sh string, acc *spaceSweepAccumulator) {
	list, err := a.DB.ListFragments(sh)
	if err != nil || len(list) == 0 {
		return
	}
	blobs, pathSHA, anc, hasTree, _ := a.Engine.ActiveBranchFilter(ctx, sh, acc.branchNorm)
	supMap := a.Engine.CollectSupersededSeqs(sh)
	bf := branchMainFilter{blobs: blobs, pathSHA: pathSHA, ancestrySeqs: anc, superseded: supMap, hasTree: hasTree}
	epiMap := a.Index.LoadSpaceEpistemicMap(ctx, sh)
	writers := a.Index.NoteWriters(ctx, sh)

	for _, rec := range list {
		if !isActiveBranchCandidate(rec, bf, acc.opts) {
			continue
		}
		if !acc.opts.OwnerView && a.Index.IsNotePaused(ctx, sh, rec.Seq) {
			continue
		}
		st, _, _ := a.ResolveFragmentStratumAndBasis(ctx, rec, epiMap, writers)
		if acc.wantStratum != memindex.StratumAll && st != acc.wantStratum {
			continue
		}
		if acc.pinnedMaxSeq > 0 && rec.Seq > acc.pinnedMaxSeq {
			acc.addedAfter++
			continue
		}
		plain, opened := a.Engine.OpenFragmentPlaintext(ctx, rec, memengine.OpenPlaintextOpts{Principal: acc.principal})
		if !opened {
			continue
		}
		k := fmt.Sprintf("%s#%d", sh, rec.Seq)
		acc.rawFrags = append(acc.rawFrags, buildRecalledFromRecord(sh, rec, plain))
		acc.recByKey[k] = rec
		acc.stratumByKey[k] = st
	}
}

func (a *App) collectCanonicalActiveEntries(ctx context.Context, opts RecallOptions, pinnedMaxSeq int64) ([]sweeps.Entry, int, error) {
	wantStratum, err := memindex.NormalizeStratum(opts.Stratum)
	if err != nil {
		return nil, 0, fmt.Errorf("recall: invalid stratum %q (want all|primary|verified|agent)", opts.Stratum)
	}
	spaces, err := a.resolveCandidateRecallSpaces(ctx, opts, nil)
	if err != nil || len(spaces) == 0 {
		return nil, 0, err
	}
	sort.Strings(spaces)
	principal := guard.Principal{Type: "Agent", ID: "local-client", Level: memengine.DefaultPrivateNoteLevel}
	if opts.OwnerView || opts.IncludeLocked {
		principal = memengine.OwnerPrincipal()
	}
	acc := &spaceSweepAccumulator{
		branchNorm:   firstNonEmptyStr(opts.Branch, "main"),
		wantStratum:  wantStratum,
		opts:         opts,
		principal:    principal,
		pinnedMaxSeq: pinnedMaxSeq,
		recByKey:     make(map[string]store.FragmentRecord),
		stratumByKey: make(map[string]string),
	}
	for _, sh := range spaces {
		a.collectOneSpaceActiveEntries(ctx, sh, acc)
	}
	gated, gErr := a.applyReadPolicyGate(ctx, opts, acc.rawFrags)
	if gErr != nil {
		return nil, 0, gErr
	}
	fresh := a.applyRecallFreshnessPolicyTraced(ctx, opts, gated, nil)
	sort.Slice(fresh, func(i, j int) bool {
		if fresh[i].Shard != fresh[j].Shard {
			return fresh[i].Shard < fresh[j].Shard
		}
		return fresh[i].Seq < fresh[j].Seq
	})
	entries := make([]sweeps.Entry, 0, len(fresh))
	for _, f := range fresh {
		k := fmt.Sprintf("%s#%d", f.Shard, f.Seq)
		entries = append(entries, sweeps.Entry{
			Frag:    f,
			Rec:     acc.recByKey[k],
			Stratum: acc.stratumByKey[k],
			Title:   sweeps.ExtractFirstHeadingOrLine(f.Text, f.Path, f.Seq),
		})
	}
	return entries, acc.addedAfter, nil
}

// RecallExhaustive performs deterministic, snapshot-pinned enumeration across 100% of active fragments
// matching (Space, Domain, Branch, Stratum) with byte-budgeted cursor paging and zero silent Top-K omission.
func (a *App) RecallExhaustive(ctx context.Context, opts RecallOptions) (*ExhaustiveRecallResult, error) {
	cur, err := sweeps.ParseCursor(opts.Cursor)
	if err != nil {
		return nil, err
	}
	partIdx, partTotal, partCanon, err := sweeps.ParsePartitionSpec(firstNonEmptyStr(opts.Partition, cur.Partition))
	if err != nil {
		return nil, err
	}
	wantStratum, err := memindex.NormalizeStratum(opts.Stratum)
	if err != nil {
		return nil, fmt.Errorf("recall: invalid stratum %q (want all|primary|verified|agent)", opts.Stratum)
	}
	allEntries, addedSince, err := a.collectCanonicalActiveEntries(ctx, opts, cur.MaxSeq)
	if err != nil {
		return nil, err
	}
	setDigest, maxSeq := sweeps.ComputeActiveSetDigest(allEntries)
	if cur.Valid && cur.MaxSeq > 0 {
		maxSeq = cur.MaxSeq
	}
	partEntries, candidates, unmatched := sweeps.PartitionAndFilter(allEntries, partIdx, partTotal, opts.Query)
	pageFrags, startIdx, endIdx := sweeps.PaginateCandidates(candidates, cur, opts.Limit, opts.PageBytes)
	sweeps.RecordPageReads(ctx, a.Index, opts.ClientID, setDigest, pageFrags)

	notes := a.EnrichRecallItemsWithOptions(ctx, pageFrags, opts.IncludeAnnotations)
	remaining := len(candidates) - endIdx
	enumSoFar := startIdx + len(pageFrags)
	nextCursor := ""
	if remaining > 0 && len(pageFrags) > 0 {
		last := pageFrags[len(pageFrags)-1]
		pinnedDigest := setDigest
		if cur.Valid && cur.SetDigest != "" {
			pinnedDigest = cur.SetDigest
		}
		nextCursor = sweeps.EncodeCursor(pinnedDigest, maxSeq, partCanon, last.Shard, last.Seq, enumSoFar)
	}
	summary := SweepPageSummary{
		Mode:            "exhaustive",
		Stratum:         wantStratum,
		SetDigest:       setDigest,
		Partition:       partCanon,
		MaxSeq:          maxSeq,
		TotalActive:     len(allEntries),
		PartitionTotal:  len(partEntries),
		ReturnedInPage:  len(notes),
		EnumeratedSoFar: enumSoFar,
		Remaining:       remaining,
		NextCursor:      nextCursor,
		Complete:        remaining == 0,
		SnapshotChanged: cur.Valid && cur.SetDigest != "" && cur.SetDigest != setDigest,
		AddedSinceSnap:  addedSince,
	}
	if strings.TrimSpace(opts.Query) != "" {
		summary.MatchedTotal = len(candidates)
		summary.UnmatchedTotal = len(unmatched)
		summary.UnmatchedRefs = unmatched
	}
	return &ExhaustiveRecallResult{Count: len(notes), Notes: notes, Sweep: summary}, nil
}

// VerifySweepCoverage deterministically checks outside the LLM that 100% of active fragments
// in scope were read in full at their current HDP via mode="exhaustive".
func (a *App) VerifySweepCoverage(ctx context.Context, clientID string, scope SweepScopeInput) (*SweepCoverageCheckResult, error) {
	sp := strings.TrimSpace(scope.Space)
	if sp == "" {
		return nil, errors.New("groundedAnswer: sweepScope.space is required")
	}
	wantStratum, err := memindex.NormalizeStratum(firstNonEmptyStr(scope.Stratum, memindex.StratumPrimary))
	if err != nil {
		return nil, fmt.Errorf("groundedAnswer: invalid sweepScope.stratum %q", scope.Stratum)
	}
	entries, _, err := a.collectCanonicalActiveEntries(ctx, RecallOptions{
		ClientID: clientID, Space: sp, Domain: strings.TrimSpace(scope.Domain),
		Branch: strings.TrimSpace(scope.Branch), AtCommit: strings.TrimSpace(scope.AtCommit), Stratum: wantStratum,
	}, 0)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("groundedAnswer: sweepScope matched 0 active %s fragments in space %q", wantStratum, sp)
	}
	setDigest, maxSeq := sweeps.ComputeActiveSetDigest(entries)
	if wantDig := strings.TrimSpace(scope.SetDigest); wantDig != "" && !strings.EqualFold(wantDig, setDigest) {
		return nil, fmt.Errorf("groundedAnswer: sweepScope.setDigest %q no longer matches active Space snapshot %q (Space changed mid-audit; re-run exhaustive recall)", wantDig, setDigest)
	}
	return sweeps.CheckReadCoverage(ctx, sweeps.CheckCoverageInput{
		Index:       a.Index,
		Scope:       scope,
		WantStratum: wantStratum,
		SetDigest:   setDigest,
		MaxSeq:      maxSeq,
		Entries:     entries,
	}), nil
}

// GroundedAnswerWithSweepRequest wraps memengine.GroundedAnswerInput with an optional universal-quantification SweepScope.
type GroundedAnswerWithSweepRequest struct {
	ClientID             string
	Principal            guard.Principal
	Claims               []receipt.Claim
	AllowUnanchoredDraft bool
	AutoAnchor           bool
	SweepScope           *SweepScopeInput
}

func (a *App) buildSweepCitationValidator(ctx context.Context, wantStratum string, stratums map[receipt.FragmentRef]string) func(receipt.FragmentRef) error {
	return func(ref receipt.FragmentRef) error {
		if wantStratum == memindex.StratumAll {
			return nil
		}
		if got, ok := stratums[ref]; ok {
			if got != wantStratum {
				return fmt.Errorf("groundedAnswer: epistemic_stratum_mismatch: citation %s#%d has stratum %q, but sweepScope requires %q", ref.Shard, ref.Seq, got, wantStratum)
			}
			return nil
		}
		rec, err := a.DB.GetFragment(ref.Shard, ref.Seq)
		if err != nil || rec.Seq == 0 || rec.Forgotten {
			return fmt.Errorf("groundedAnswer: cited fragment %s#%d not found", ref.Shard, ref.Seq)
		}
		var writers map[int64]string
		if a.Index != nil {
			writers = a.Index.NoteWriters(ctx, ref.Shard)
		}
		gotStratum, _, _ := a.ResolveFragmentStratumAndBasis(ctx, rec, nil, writers)
		if gotStratum != wantStratum {
			return fmt.Errorf("groundedAnswer: epistemic_stratum_mismatch: citation %s#%d has stratum %q, but sweepScope requires %q", ref.Shard, ref.Seq, gotStratum, wantStratum)
		}
		return nil
	}
}

// GroundedAnswerWithSweep enforces SweepScope completeness (100% exhaustive read) and citation stratum purity
// outside the LLM before delegating to Engine.GroundedAnswer.
func (a *App) GroundedAnswerWithSweep(ctx context.Context, req GroundedAnswerWithSweepRequest) (any, error) {
	var sweepProof *receipt.SweepCoverageProof
	var validateCite func(ref receipt.FragmentRef) error
	if req.SweepScope != nil {
		cov, err := a.VerifySweepCoverage(ctx, req.ClientID, *req.SweepScope)
		if err != nil {
			return nil, err
		}
		if !cov.OK {
			return map[string]any{
				"answer":           "",
				"ungrounded":       true,
				"receiptStatus":    "incomplete_sweep",
				"ungroundedReason": fmt.Sprintf("exhaustive sweep incomplete: %d of %d %s fragments unread (finish paging recall with mode=\"exhaustive\")", len(cov.UnreadRefs), cov.Proof.TotalActive, cov.Proof.Stratum),
				"sweepCoverage":    cov.Proof,
				"unreadRefs":       cov.UnreadRefs,
				"truthNote":        receipt.TruthNote,
			}, nil
		}
		sweepProof = cov.Proof
		validateCite = a.buildSweepCitationValidator(ctx, cov.Proof.Stratum, cov.ActiveStratums)
	}
	pr := req.Principal
	if pr.ID == "" {
		pr = guard.Principal{Type: "Agent", ID: "mcp:" + firstNonEmptyStr(req.ClientID, "mcp"), Level: memengine.DefaultPrivateNoteLevel}
	}
	return a.Engine.GroundedAnswer(ctx, memengine.GroundedAnswerInput{
		Claims:               req.Claims,
		Principal:            pr,
		AllowUnanchoredDraft: req.AllowUnanchoredDraft,
		AutoAnchor:           req.AutoAnchor,
		SweepCoverage:        sweepProof,
		ValidateCitation:     validateCite,
	})
}

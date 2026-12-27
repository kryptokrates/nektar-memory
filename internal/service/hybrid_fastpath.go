package service

import (
	"context"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

type branchMainFilter struct {
	blobs        map[string]bool
	pathSHA      map[string]bool
	ancestrySeqs map[int64]bool
	superseded   map[int64]int64
	hasTree      bool
}

func (a *App) tryOpenFastPathHit(
	ctx context.Context,
	h memindex.SearchHit,
	opts RecallOptions,
	principal guard.Principal,
	bf branchMainFilter,
	sup *SuppressedRecallSummary,
) (memengine.RecalledFragment, bool) {
	if !opts.OwnerView && a.Index.IsNotePaused(ctx, h.Shard, h.Seq) {
		if sup != nil {
			sup.Paused++
		}
		return memengine.RecalledFragment{}, false
	}
	rec, err := a.DB.GetFragment(h.Shard, h.Seq)
	if err != nil || rec.Seq == 0 || rec.Forgotten || rec.Class == "retraction" {
		return memengine.RecalledFragment{}, false
	}
	if bf.hasTree {
		inTree := (rec.BlobHash != "" && bf.blobs[rec.BlobHash]) ||
			(rec.Path != "" && rec.ContentSHA256 != "" && bf.pathSHA[rec.Path+"\x00"+strings.ToLower(rec.ContentSHA256)]) ||
			(strings.Contains(rec.Path, "#slot_") && bf.ancestrySeqs[rec.Seq])
		if !inTree {
			return memengine.RecalledFragment{}, false
		}
	}
	if !opts.IncludeLocked && !opts.OwnerView && rec.Level >= memengine.LockedNoteLevel {
		if sup != nil {
			sup.LockedWithheld++
		}
		return memengine.RecalledFragment{}, false
	}
	supSeq := bf.superseded[rec.Seq]
	if supSeq == 0 {
		supSeq, _ = a.DB.SupersededBy(rec.Shard, rec.Seq)
	}
	if supSeq > 0 {
		if !bf.hasTree || len(bf.ancestrySeqs) == 0 || bf.ancestrySeqs[supSeq] {
			if sup != nil {
				sup.Superseded++
			}
			return memengine.RecalledFragment{}, false
		}
	}
	if !checkFragmentDomainAndTime(rec, opts, sup) {
		return memengine.RecalledFragment{}, false
	}
	if !a.matchesRequestedStratum(ctx, rec, opts.Stratum) {
		return memengine.RecalledFragment{}, false
	}
	plain, opened := a.Engine.OpenFragmentPlaintext(ctx, rec, memengine.OpenPlaintextOpts{Principal: principal})
	if !opened {
		return memengine.RecalledFragment{}, false
	}
	var refines []core.RefinementEdge
	if len(rec.Provenance) > 0 {
		if prov, pErr := core.ParseProvenance(rec.Provenance); pErr == nil {
			refines = prov.Refines
		}
	}
	crossProv := memrepo.BuildCrossUserProvenance(rec, refines, func(shard string, seq int64, hdp string) (store.FragmentRecord, bool) {
		if a.DB == nil || shard == "" {
			return store.FragmentRecord{}, false
		}
		if seq > 0 {
			if pf, gErr := a.DB.GetFragment(shard, seq); gErr == nil && !pf.Forgotten {
				return pf, true
			}
		}
		if len(hdp) == 64 {
			if all, lErr := a.DB.ListFragments(shard); lErr == nil {
				for _, pf := range all {
					if !pf.Forgotten && strings.EqualFold(pf.HDP, hdp) {
						return pf, true
					}
				}
			}
		}
		return store.FragmentRecord{}, false
	})
	return memengine.RecalledFragment{
		Shard:        rec.Shard,
		Seq:          rec.Seq,
		Path:         rec.Path,
		CommitHash:   rec.CommitHash,
		Text:         string(plain),
		HDP:          rec.HDP,
		Leaf:         rec.Leaf,
		Level:        rec.Level,
		Class:        rec.Class,
		Public:       rec.Public,
		LatticeEpoch: rec.LatticeEpoch,
		Refines:      refines,
		AnchorTxID:   rec.AnchorTxID,
		Tainted:      rec.Tainted,
		Provenance:   crossProv,
		MatchMode:    "fts5",
		CreatedAt:    rec.CreatedAt,
	}, true
}

func (a *App) recallHybridFastPath(
	ctx context.Context,
	opts RecallOptions,
	principal guard.Principal,
	allowedSpaces map[string]bool,
	ftsRank map[string]float64,
	limit int,
	sup *SuppressedRecallSummary,
	sigMap map[string][]memindex.HybridSignal,
) ([]memengine.RecalledFragment, bool) {
	hits, err := a.Index.SearchHybridRRF(ctx, memindex.HybridQuery{
		Query:             opts.Query,
		Shard:             strings.TrimSpace(opts.Space),
		ActiveFiles:       opts.ActiveFiles,
		CWD:               opts.CWD,
		DeterministicMode: opts.SkipDriftCheck || strings.TrimSpace(opts.AtCommit) != "",
		Limit:             limit * 4,
		Explain:           opts.Explain,
	})
	if err != nil || len(hits) == 0 {
		return nil, false
	}
	for _, h := range hits {
		key := fmt.Sprintf("%s#%d", h.Shard, h.Seq)
		ftsRank[key] = h.Rank
		if sigMap != nil && len(h.Signals) > 0 {
			sigMap[key] = h.Signals
		}
	}
	branchNorm := strings.TrimSpace(opts.Branch)
	if branchNorm == "" {
		branchNorm = "main"
	}
	if opts.IncludeLocked {
		return nil, false
	}

	branchFilters := make(map[string]branchMainFilter, len(allowedSpaces))
	getBranchFilter := func(sh string) branchMainFilter {
		if bf, ok := branchFilters[sh]; ok {
			return bf
		}
		blobs, pathSHA, anc, hasTree, _ := a.Engine.ActiveBranchFilter(ctx, sh, branchNorm)
		sup := a.Engine.CollectSupersededSeqs(sh)
		bf := branchMainFilter{blobs: blobs, pathSHA: pathSHA, ancestrySeqs: anc, superseded: sup, hasTree: hasTree}
		branchFilters[sh] = bf
		return bf
	}

	seen := make(map[string]bool, len(hits))
	fastResults := make([]memengine.RecalledFragment, 0, limit)
	for _, h := range hits {
		if len(fastResults) >= limit {
			break
		}
		if !allowedSpaces[h.Shard] {
			if sup != nil {
				sup.SpaceFiltered++
			}
			continue
		}
		key := fmt.Sprintf("%s#%d", h.Shard, h.Seq)
		if seen[key] {
			continue
		}
		seen[key] = true
		if frag, ok := a.tryOpenFastPathHit(ctx, h, opts, principal, getBranchFilter(h.Shard), sup); ok {
			fastResults = append(fastResults, frag)
		}
	}
	if len(fastResults) == 0 {
		return nil, false
	}
	if client := strings.TrimSpace(opts.ClientID); client != "" {
		sh := strings.TrimSpace(opts.Space)
		if sh == "" {
			sh = "*"
		}
		_ = a.Index.RecordAccess(ctx, memindex.AccessLogRecord{Client: client, Op: "read", Shard: sh, Tool: "recall"})
	}
	return a.applyRecallFreshnessPolicyTraced(ctx, opts, a.enrichRecalledWithGraphAndSessions(ctx, opts, principal, allowedSpaces, fastResults), sup), true
}

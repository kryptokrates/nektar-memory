package service

import (
	"context"
	"sort"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

// RecallItemMeta wraps RecalledFragment with stable "who said it" author, epistemic stratum, and revision depth fields.
type RecallItemMeta struct {
	memengine.RecalledFragment
	Author         string           `json:"author"`
	AuthorLabel    string           `json:"authorLabel"`
	Version        int              `json:"version"`
	HasHistory     bool             `json:"hasHistory"`
	IsHumanTruth   bool             `json:"isHumanTruth"`
	Stratum        string           `json:"stratum"`
	EpistemicBasis string           `json:"epistemicBasis,omitempty"`
	Annotations    []RecallItemMeta `json:"annotations,omitempty"`
}

type recallSpaceMeta struct {
	recs     map[int64]store.FragmentRecord
	writers  map[int64]string
	epiMap   map[int64]memindex.EpistemicRow
	versions map[int64]int
	supMap   map[int64]int64
}

func (a *App) loadRecallSpaceMeta(ctx context.Context, sp string, cache map[string]*recallSpaceMeta) *recallSpaceMeta {
	if sc, ok := cache[sp]; ok {
		return sc
	}
	sc := &recallSpaceMeta{
		recs:     make(map[int64]store.FragmentRecord),
		versions: make(map[int64]int),
	}
	cache[sp] = sc
	if a == nil {
		return sc
	}
	if a.Index != nil {
		sc.writers = a.Index.NoteWriters(ctx, sp)
		sc.epiMap = a.Index.LoadSpaceEpistemicMap(ctx, sp)
	}
	if a.Engine != nil {
		sc.supMap = a.Engine.CollectSupersededSeqs(sp)
	}
	if a.DB == nil {
		return sc
	}
	list, err := a.DB.ListFragments(sp)
	if err != nil {
		return sc
	}
	for _, r := range list {
		if r.Seq > 0 {
			sc.recs[r.Seq] = r
		}
	}
	sc.versions = fragstore.ResolveSpaceVersionDepths(list, sp)
	return sc
}

// EnrichRecallItems attaches author attribution, epistemic stratum, human-truth status, and version numbers to recall hits.
func (a *App) EnrichRecallItems(ctx context.Context, items []memengine.RecalledFragment) []RecallItemMeta {
	return a.EnrichRecallItemsWithOptions(ctx, items, false)
}

// EnrichRecallItemsWithOptions attaches epistemic metadata and optionally collects linked non-primary marginalia under primary items.
func (a *App) EnrichRecallItemsWithOptions(ctx context.Context, items []memengine.RecalledFragment, includeAnnotations bool) []RecallItemMeta {
	out := make([]RecallItemMeta, 0, len(items))
	if len(items) == 0 {
		return out
	}
	cache := make(map[string]*recallSpaceMeta)
	for _, it := range items {
		sc := a.loadRecallSpaceMeta(ctx, it.Shard, cache)
		rec := sc.recs[it.Seq]
		if rec.Shard == "" {
			rec.Shard = it.Shard
			rec.Seq = it.Seq
			rec.Class = it.Class
		}
		stratum, basis, author := a.ResolveFragmentStratumAndBasis(ctx, rec, sc.epiMap, sc.writers)
		ver := sc.versions[it.Seq]
		if ver < 1 {
			ver = 1
		}
		meta := RecallItemMeta{
			RecalledFragment: it,
			Author:           author,
			AuthorLabel:      fragstore.FormatAuthorLabel(author),
			Version:          ver,
			HasHistory:       ver > 1,
			IsHumanTruth:     stratum == memindex.StratumPrimary,
			Stratum:          stratum,
			EpistemicBasis:   basis,
		}
		if includeAnnotations && stratum == memindex.StratumPrimary && a != nil && a.Engine != nil {
			meta.Annotations = a.collectFragmentAnnotations(ctx, it.Shard, it.Seq, sc)
		}
		out = append(out, meta)
	}
	return out
}

func (a *App) collectFragmentAnnotations(ctx context.Context, space string, targetSeq int64, sc *recallSpaceMeta) []RecallItemMeta {
	if a == nil || a.Engine == nil || sc == nil || targetSeq <= 0 {
		return nil
	}
	var anns []RecallItemMeta
	for seq, rec := range sc.recs {
		if seq == targetSeq || rec.Forgotten || rec.Level >= memengine.LockedNoteLevel || sc.supMap[seq] > 0 || len(rec.Provenance) == 0 {
			continue
		}
		st, basis, author := a.ResolveFragmentStratumAndBasis(ctx, rec, sc.epiMap, sc.writers)
		if st == memindex.StratumPrimary {
			continue
		}
		prov, err := core.ParseProvenance(rec.Provenance)
		if err != nil {
			continue
		}
		linked := false
		for _, e := range prov.Refines {
			if e.TargetSeq == targetSeq && (e.TargetShard == "" || strings.EqualFold(e.TargetShard, space)) && e.Kind != core.RefinementSupersedes {
				linked = true
				break
			}
		}
		if !linked {
			continue
		}
		plain, ok := a.Engine.OpenLocalFragmentPreview(ctx, rec)
		if !ok {
			continue
		}
		ver := sc.versions[seq]
		if ver < 1 {
			ver = 1
		}
		anns = append(anns, RecallItemMeta{
			RecalledFragment: memengine.RecalledFragment{
				Shard: space, Seq: seq, Path: rec.Path, Text: plain, HDP: rec.HDP, Leaf: rec.Leaf,
				Level: rec.Level, Class: rec.Class, Refines: prov.Refines, CreatedAt: rec.CreatedAt,
			},
			Author: author, AuthorLabel: fragstore.FormatAuthorLabel(author),
			Version: ver, HasHistory: ver > 1, IsHumanTruth: false, Stratum: st, EpistemicBasis: basis,
		})
	}
	sort.Slice(anns, func(i, j int) bool { return anns[i].Seq < anns[j].Seq })
	return anns
}

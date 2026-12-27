package uisurface

import (
	"context"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

type uiSpaceMeta struct {
	recs     map[int64]store.FragmentRecord
	writers  map[int64]string
	epiMap   map[int64]memindex.EpistemicRow
	versions map[int64]int
}

func loadSpaceFragmentRecords(app *service.App, sp string) ([]store.FragmentRecord, map[int64]store.FragmentRecord) {
	recs := make(map[int64]store.FragmentRecord)
	if app == nil || app.DB == nil {
		return nil, recs
	}
	list, err := app.DB.ListFragments(sp)
	if err != nil {
		return nil, recs
	}
	for _, r := range list {
		if r.Seq > 0 {
			recs[r.Seq] = r
		}
	}
	return list, recs
}

func loadUISpaceMeta(ctx context.Context, app *service.App, sp string, cache map[string]*uiSpaceMeta) *uiSpaceMeta {
	if m, ok := cache[sp]; ok {
		return m
	}
	list, recs := loadSpaceFragmentRecords(app, sp)
	m := &uiSpaceMeta{
		recs:     recs,
		versions: fragstore.ResolveSpaceVersionDepths(list, sp),
	}
	if app != nil && app.Index != nil {
		m.writers = app.Index.NoteWriters(ctx, sp)
		m.epiMap = app.Index.LoadSpaceEpistemicMap(ctx, sp)
	}
	cache[sp] = m
	return m
}

func applyEpistemicMetaToCard(ctx context.Context, app *service.App, card *MemoryCard, rec store.FragmentRecord, sm *uiSpaceMeta) {
	st, basis, resolvedAuthor := app.ResolveFragmentStratumAndBasis(ctx, rec, sm.epiMap, sm.writers)
	author := card.Author
	if resolvedAuthor != "" {
		author = resolvedAuthor
		card.Author = author
		card.AuthorLabel = fragstore.FormatAuthorLabel(author)
	}
	card.Stratum = st
	if card.EpistemicBasis == "" {
		card.EpistemicBasis = basis
	}
	if !card.IsHumanTruth && (st == memindex.StratumPrimary || fragstore.IsHumanAuthor(author) || card.EpistemicBasis == memindex.EpistemicOwnerAsserted) {
		card.IsHumanTruth = true
	}
}

// EnrichMemoryCards attaches author, authorLabel, version, hasHistory, and human-truth metadata to active cards.
func EnrichMemoryCards(ctx context.Context, app *service.App, items []MemoryCard) {
	if app == nil || len(items) == 0 {
		return
	}
	cache := make(map[string]*uiSpaceMeta)
	for i := range items {
		sp := strings.TrimSpace(items[i].Space)
		sm := loadUISpaceMeta(ctx, app, sp, cache)
		rec := sm.recs[items[i].Seq]
		author := fragstore.ResolveFragmentAuthor(rec, sm.writers)
		if ver := sm.versions[items[i].Seq]; ver > items[i].Version {
			items[i].Version = ver
		}
		if items[i].Version < 1 {
			items[i].Version = 1
		}
		items[i].HasHistory = items[i].Version > 1
		items[i].Author = author
		items[i].AuthorLabel = fragstore.FormatAuthorLabel(author)
		items[i].Tainted = rec.Tainted
		var refines []core.RefinementEdge
		if len(rec.Provenance) > 0 {
			if prov, pErr := core.ParseProvenance(rec.Provenance); pErr == nil {
				refines = prov.Refines
			}
		}
		items[i].Provenance = memrepo.BuildCrossUserProvenance(rec, refines, func(shard string, seq int64, hdp string) (store.FragmentRecord, bool) {
			psm := loadUISpaceMeta(ctx, app, shard, cache)
			if seq > 0 {
				if pr, ok := psm.recs[seq]; ok && !pr.Forgotten {
					return pr, true
				}
			}
			if len(hdp) == 64 {
				for _, pr := range psm.recs {
					if !pr.Forgotten && strings.EqualFold(pr.HDP, hdp) {
						return pr, true
					}
				}
			}
			return store.FragmentRecord{}, false
		})
		applyEpistemicMetaToCard(ctx, app, &items[i], rec, sm)
	}
}

// enrichVersionNodes attaches per-version authorship and line diffs across the read-only v1..vN chain.
func enrichVersionNodes(ctx context.Context, app *service.App, sp string, nodes []VersionNode) {
	if len(nodes) == 0 {
		return
	}
	var writers map[int64]string
	if app != nil && app.Index != nil {
		writers = app.Index.NoteWriters(ctx, sp)
	}
	_, recsBySeq := loadSpaceFragmentRecords(app, sp)
	for i := range nodes {
		rec := recsBySeq[nodes[i].Seq]
		if rec.Shard == "" {
			rec.Shard = sp
			rec.Seq = nodes[i].Seq
		}
		st, _, author := app.ResolveFragmentStratumAndBasis(ctx, rec, nil, writers)
		nodes[i].Author = author
		nodes[i].AuthorLabel = fragstore.FormatAuthorLabel(author)
		nodes[i].IsHuman = st == memindex.StratumPrimary
		if i == 0 {
			nodes[i].DiffSummary = "Initial version"
		} else {
			nodes[i].DiffLines, nodes[i].DiffSummary = fragstore.ComputeLineDiff(nodes[i-1].Text, nodes[i].Text)
		}
	}
}

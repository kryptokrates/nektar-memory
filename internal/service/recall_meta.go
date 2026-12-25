package service

import (
	"context"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

// RecallItemMeta wraps RecalledFragment with stable "who said it" author and revision depth fields.
type RecallItemMeta struct {
	memengine.RecalledFragment
	Author       string `json:"author"`
	AuthorLabel  string `json:"authorLabel"`
	Version      int    `json:"version"`
	HasHistory   bool   `json:"hasHistory"`
	IsHumanTruth bool   `json:"isHumanTruth"`
}

type recallSpaceMeta struct {
	recs     map[int64]store.FragmentRecord
	writers  map[int64]string
	versions map[int64]int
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

func (a *App) isHumanRecallHit(ctx context.Context, it memengine.RecalledFragment, author string) bool {
	if fragstore.IsHumanAuthor(author) {
		return true
	}
	if a == nil {
		return false
	}
	if a.Index != nil {
		if basis, _, ok := a.Index.GetNoteEpistemicBasis(ctx, it.Shard, it.Seq); ok && basis == memindex.EpistemicOwnerAsserted {
			return true
		}
	}
	return a.DB != nil && fragstore.IsAuthorityFragment(ctx, a.DB, it.Shard, it.Seq)
}

// EnrichRecallItems attaches author attribution, human-truth status, and version numbers to recall hits.
func (a *App) EnrichRecallItems(ctx context.Context, items []memengine.RecalledFragment) []RecallItemMeta {
	out := make([]RecallItemMeta, 0, len(items))
	if len(items) == 0 {
		return out
	}
	cache := make(map[string]*recallSpaceMeta)
	for _, it := range items {
		sc := a.loadRecallSpaceMeta(ctx, it.Shard, cache)
		author := fragstore.ResolveFragmentAuthor(sc.recs[it.Seq], sc.writers)
		ver := sc.versions[it.Seq]
		if ver < 1 {
			ver = 1
		}
		out = append(out, RecallItemMeta{
			RecalledFragment: it,
			Author:           author,
			AuthorLabel:      fragstore.FormatAuthorLabel(author),
			Version:          ver,
			HasHistory:       ver > 1,
			IsHumanTruth:     a.isHumanRecallHit(ctx, it, author),
		})
	}
	return out
}

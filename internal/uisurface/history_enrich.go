package uisurface

import (
	"context"
	"strings"

	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

type uiSpaceMeta struct {
	recs     map[int64]store.FragmentRecord
	writers  map[int64]string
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
	}
	cache[sp] = m
	return m
}

func isVersionHumanTruth(ctx context.Context, app *service.App, sp string, seq int64, author string) bool {
	if fragstore.IsHumanAuthor(author) {
		return true
	}
	if app == nil || app.Index == nil {
		return false
	}
	basis, _, ok := app.Index.GetNoteEpistemicBasis(ctx, sp, seq)
	return ok && basis == memindex.EpistemicOwnerAsserted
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
		if !items[i].IsHumanTruth && (fragstore.IsHumanAuthor(author) || items[i].EpistemicBasis == memindex.EpistemicOwnerAsserted) {
			items[i].IsHumanTruth = true
		}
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
		author := fragstore.ResolveFragmentAuthor(recsBySeq[nodes[i].Seq], writers)
		nodes[i].Author = author
		nodes[i].AuthorLabel = fragstore.FormatAuthorLabel(author)
		nodes[i].IsHuman = isVersionHumanTruth(ctx, app, sp, nodes[i].Seq, author)
		if i == 0 {
			nodes[i].DiffSummary = "Initial version"
		} else {
			nodes[i].DiffLines, nodes[i].DiffSummary = fragstore.ComputeLineDiff(nodes[i-1].Text, nodes[i].Text)
		}
	}
}

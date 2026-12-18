package memindex

import (
	"context"
	"testing"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
)

func newTestIndex(t *testing.T) *Index {
	t.Helper()
	db, err := store.OpenWithMigrations(":memory:", Migration)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	idx, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	return idx
}

func TestWikilinkAndMarkdownGraphIndexingAndLockedExclusion(t *testing.T) {
	ctx := context.Background()
	idx := newTestIndex(t)

	note1 := `---
tags: [architecture, api]
aliases: [API Guide]
---
# API Conventions

Always use UTC timestamps. See [[Auth Token Flow|Auth Flow]], [Rate Limits](./rate-limits.md), and [[Missing Spec]].
Discussion tagged #backend.

> [!LOCK]
> Secret link [[TopSecretVault]] and #classified_tag must never enter graph tables!
`
	note2 := "# Auth Token Flow\n\nTokens expire in 15m. Back-reference to [[API Guide]]. #security\n"
	note3 := "# Rate Limits\n\nDefault burst is 100 rps.\n"
	note4 := "# Unconnected Scratch\n\nStandalone note.\n"

	if err := idx.IndexFragment(ctx, "work", 1, 25, "memory/api-conventions.md", note1); err != nil {
		t.Fatal(err)
	}
	if err := idx.IndexFragment(ctx, "work", 2, 25, "memory/auth-token-flow.md", note2); err != nil {
		t.Fatal(err)
	}
	if err := idx.IndexFragment(ctx, "work", 3, 25, "memory/rate-limits.md", note3); err != nil {
		t.Fatal(err)
	}
	if err := idx.IndexFragment(ctx, "work", 4, 25, "memory/scratch.md", note4); err != nil {
		t.Fatal(err)
	}
	// Locked L80 note must be completely omitted from FTS5 and graph tables.
	if err := idx.IndexFragment(ctx, "work", 5, memengine.LockedNoteLevel, "vault/keys.md", "Links [[API Conventions]] #vault"); err != nil {
		t.Fatal(err)
	}

	// 1. Verify 1-hop neighbors of note 1 -> notes 2 and 3 (never locked note 5, never missing spec).
	neighbors, err := idx.Neighbors1Hop(ctx, "work", []int64{1}, 10)
	if err != nil {
		t.Fatal(err)
	}
	nSet := make(map[int64]bool)
	for _, n := range neighbors {
		nSet[n] = true
	}
	if !nSet[2] || !nSet[3] || nSet[5] || nSet[4] {
		t.Fatalf("expected neighbors {2,3}, got %v", neighbors)
	}

	// 2. Verify outgoing links, backlinks (via alias [[API Guide]]), tags, and [!LOCK] callout stripping.
	conn1, err := idx.NoteLinksAndBacklinks(ctx, "work", 1, "memory/api-conventions.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, tag := range conn1.Tags {
		if tag == "classified_tag" {
			t.Fatalf("[!LOCK] callout tag leaked into memory_tags: %v", conn1.Tags)
		}
	}
	for _, out := range conn1.Outgoing {
		if out.DstTarget == "topsecretvault" {
			t.Fatalf("[!LOCK] callout wikilink leaked into memory_edges: %+v", out)
		}
	}
	if len(conn1.Backlinks) != 1 || conn1.Backlinks[0].SrcSeq != 2 {
		t.Fatalf("expected 1 backlink from note 2 via alias [[API Guide]], got %+v", conn1.Backlinks)
	}

	// 3. BuildSpaceGraph reports resolved edges, unresolved [[Missing Spec]], and orphan note 4.
	graph, err := idx.BuildSpaceGraph(ctx, "work", []GraphNodeInput{
		{Seq: 1, Path: "memory/api-conventions.md", Title: "API Conventions"},
		{Seq: 2, Path: "memory/auth-token-flow.md", Title: "Auth Token Flow"},
		{Seq: 3, Path: "memory/rate-limits.md", Title: "Rate Limits"},
		{Seq: 4, Path: "memory/scratch.md", Title: "Unconnected Scratch"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(graph.Edges) != 3 {
		t.Fatalf("expected 3 resolved edges (1->2, 1->3, 2->1), got %d: %+v", len(graph.Edges), graph.Edges)
	}
	if len(graph.UnresolvedLinks) != 1 || graph.UnresolvedLinks[0].DstTarget != "missing-spec" {
		t.Fatalf("expected unresolved link 'missing-spec', got %+v", graph.UnresolvedLinks)
	}
	if len(graph.OrphanSeqs) != 1 || graph.OrphanSeqs[0] != 4 {
		t.Fatalf("expected orphan seq [4], got %v", graph.OrphanSeqs)
	}
}

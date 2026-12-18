package ilang

import (
	"testing"
	"time"
)

func TestConsolidateBrainDetectsDuplicatesConflictsAndBrokenWikilinks(t *testing.T) {
	now := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	files := map[string]string{
		"memory/db-choice.md": `# Database Standard

We standardized all local indexing on pure-Go SQLite FTS5 with zero CGO dependencies across every platform.

::FACT{key:primary_index|value:sqlite_fts5|by:owner|conf:confirmed}

See [[Search Design]] and [[NonExistent Spec]].
`,
		"memory/db-choice-copy.md": `# Database Standard Copy

We standardized all local indexing on pure-Go SQLite FTS5 with zero CGO dependencies across every platform.
`,
		"memory/search-design.md": `# Search Design

::FACT{key:primary_index|value:postgres_pgvector|by:agent_inferred|conf:tentative|last:2026-10-01}

> [!LOCK]
> Hidden secret link [[PrivateVaultOnly]] must never trigger a broken wikilink alert.
`,
		"memory/excluded-legacy.md": `# Legacy Notes

::FACT{key:old_flag|value:v1}
::FACT{key:old_flag|value:v2}
::EXCLUDE{id:old_flag|out:old_flag|why:primary_index}
`,
	}

	rep := ConsolidateBrain(ConsolidateOpts{
		Space:               "work",
		Files:               files,
		SimilarityThreshold: 0.75,
		Now:                 now,
	})
	if rep.OK {
		t.Fatalf("expected consolidate report OK=false when duplicates/conflicts/broken links exist")
	}
	if len(rep.Duplicates) != 1 || rep.Duplicates[0].FileA != "memory/db-choice-copy.md" && rep.Duplicates[0].FileB != "memory/db-choice-copy.md" {
		t.Fatalf("expected 1 duplicate pair between db-choice.md and db-choice-copy.md, got %+v", rep.Duplicates)
	}
	if len(rep.Conflicts) != 1 || rep.Conflicts[0].Key != "primary_index" {
		t.Fatalf("expected 1 active conflict on primary_index (and old_flag excluded), got %+v", rep.Conflicts)
	}
	if len(rep.BrokenWikiLinks) != 1 || rep.BrokenWikiLinks[0].Target != "NonExistent Spec" {
		t.Fatalf("expected 1 broken wikilink ('NonExistent Spec', ignoring [!LOCK] block and resolved [[Search Design]]), got %+v", rep.BrokenWikiLinks)
	}
	if rep.Hygiene == nil || len(rep.Hygiene.Decays) == 0 {
		t.Fatalf("expected Hygiene TTL decay finding for 2026-10-01 tentative block, got %+v", rep.Hygiene)
	}
}

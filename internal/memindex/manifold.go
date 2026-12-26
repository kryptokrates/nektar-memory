package memindex

import (
	"container/heap"
	"context"
	"database/sql"
	"sort"
	"strings"

	"github.com/kryptokrates/nektar-memory/internal/shingle"
)

// ShingleManifoldVersion returns the deterministic SHA-256 content version (16-byte / 32-hex prefix)
// of the shingle algorithm, vector dimensionality, stopword list, and all registered concept clusters.
func ShingleManifoldVersion() string {
	return shingle.ManifoldVersion()
}

// ensureManifoldVersion purges any legacy v1 FTS tables and invalidates shingle vectors
// computed under a different vocabulary/projection version so incompatible vectors never mix.
func (idx *Index) ensureManifoldVersion(ctx context.Context) error {
	if idx == nil || idx.db == nil {
		return nil
	}
	want := ShingleManifoldVersion()
	rdb, unlock := idx.db.ReadConn()
	var stored string
	var staleCount, legacyDocs, legacySess int
	_ = rdb.QueryRowContext(ctx, `SELECT value FROM memindex_meta WHERE key = 'shingle_manifold_version'`).Scan(&stored)
	_ = rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM memory_shingles WHERE manifold_version != ?`, want).Scan(&staleCount)
	_ = rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='memory_docs_fts'`).Scan(&legacyDocs)
	_ = rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='session_capsules_fts'`).Scan(&legacySess)
	unlock()
	if stored == want && staleCount == 0 && legacyDocs == 0 && legacySess == 0 {
		return nil
	}
	return idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS memory_docs_fts`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS session_capsules_fts`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM memindex_meta WHERE key = 'hybrid_v2_backfilled'`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM memory_shingles WHERE manifold_version != ?`, want); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO memindex_meta(key, value) VALUES ('shingle_manifold_version', ?)`, want)
		return err
	})
}

// ReindexManifold recomputes all deterministic shingle vectors for unlocked documents using openFn.
// Safe to invoke after a ShingleManifoldVersion() bump; never touches Vault Access Level (level >= 80).
func (idx *Index) ReindexManifold(ctx context.Context, docs []struct {
	Shard string
	Seq   int64
	Level int
	Path  string
	Body  string
}) error {
	if idx == nil || idx.db == nil {
		return nil
	}
	want := ShingleManifoldVersion()
	return idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		for _, d := range docs {
			if d.Seq <= 0 || strings.TrimSpace(d.Shard) == "" || d.Level >= 80 {
				continue
			}
			safe := strings.TrimSpace(stripInlineLockedCallouts(d.Body))
			if safe == "" {
				continue
			}
			if err := indexShinglesTx(ctx, tx, d.Shard, d.Seq, d.Path, safe); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO memindex_meta(key, value) VALUES ('shingle_manifold_version', ?)`, want)
		return err
	})
}

// shingleMinHeap retains the deterministic top-k highest-cosine hits across an entire Space
// in O(k) memory with zero silent truncation past 4,000 notes (arXiv:2506.13246v1 §2).
type shingleMinHeap []SearchHit

func (h shingleMinHeap) Len() int { return len(h) }
func (h shingleMinHeap) Less(i, j int) bool {
	// Heap root is the WORST kept candidate: higher Rank (less negative cosine) or older Seq.
	if h[i].Rank != h[j].Rank {
		return h[i].Rank > h[j].Rank
	}
	if h[i].Seq != h[j].Seq {
		return h[i].Seq < h[j].Seq
	}
	return h[i].Shard > h[j].Shard
}
func (h shingleMinHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *shingleMinHeap) Push(x any)   { *h = append(*h, x.(SearchHit)) }
func (h *shingleMinHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

func isBetterSearchHit(a, b SearchHit) bool {
	if a.Rank != b.Rank {
		return a.Rank < b.Rank
	}
	if a.Seq != b.Seq {
		return a.Seq > b.Seq
	}
	return a.Shard < b.Shard
}

func pushTopKSearchHit(h *shingleMinHeap, cand SearchHit, k int) {
	if k <= 0 {
		return
	}
	if h.Len() < k {
		heap.Push(h, cand)
		return
	}
	if isBetterSearchHit(cand, (*h)[0]) {
		(*h)[0] = cand
		heap.Fix(h, 0)
	}
}

func extractQueryStems(query string) []string {
	rawToks := shingle.TokenizeForConcepts(query)
	seenStem := make(map[string]bool, len(rawToks))
	var stems []string
	for _, t := range rawToks {
		if shingle.EnglishQueryStopWords[t] || len(t) < 2 {
			continue
		}
		st := shingle.SimpleEnglishStem(t)
		if st == "" {
			st = t
		}
		if !seenStem[st] {
			seenStem[st] = true
			stems = append(stems, st)
		}
	}
	if len(stems) > 0 {
		return stems
	}
	for _, t := range rawToks {
		st := shingle.SimpleEnglishStem(t)
		if st != "" && !seenStem[st] {
			seenStem[st] = true
			stems = append(stems, st)
		}
	}
	return stems
}

func scoreDeterministicStemCoverage(text string, stems []string) float64 {
	low := strings.ToLower(text)
	var score float64
	for _, st := range stems {
		c := strings.Count(low, st)
		if c == 0 {
			continue
		}
		if c > 4 {
			c = 4
		}
		// Distinct stem match dominates raw repetition, zero global IDF dependency.
		score += 1.0 + 0.1*float64(c-1)
	}
	if score == 0 {
		return 0.5
	}
	return score
}

// searchFTSV2Deterministic ranks matching documents (seq <= maxSeq when maxSeq > 0) purely by
// per-document matched query-stem coverage without global BM25 IDF, so future writes at seq > maxSeq
// cannot shift historical rankings (arXiv:2506.13246v1 §2 epistemic repeatability).
func (idx *Index) searchFTSV2Deterministic(ctx context.Context, query, shard string, maxSeq int64, limit int) ([]SearchHit, error) {
	if idx == nil || idx.db == nil {
		return nil, nil
	}
	ftsExpr := buildFTSQueryFiltered(query, true)
	if ftsExpr == "" {
		return nil, nil
	}
	stems := extractQueryStems(query)

	rdb, unlock := idx.db.ReadConn()
	defer unlock()

	var sb strings.Builder
	var args []any
	sb.WriteString(`SELECT shard, seq, path, body FROM memory_docs_fts_v2 WHERE memory_docs_fts_v2 MATCH ?`)
	args = append(args, ftsExpr)
	if sp := strings.TrimSpace(shard); sp != "" {
		sb.WriteString(` AND shard = ?`)
		args = append(args, sp)
	}
	if maxSeq > 0 {
		sb.WriteString(` AND seq <= ?`)
		args = append(args, maxSeq)
	}
	sb.WriteString(` ORDER BY shard ASC, seq ASC`)

	rows, err := rdb.QueryContext(ctx, sb.String(), args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var top shingleMinHeap
	for rows.Next() {
		var sh, p, body string
		var seq int64
		if rows.Scan(&sh, &seq, &p, &body) != nil {
			continue
		}
		score := scoreDeterministicStemCoverage(p+" "+body, stems)
		pushTopKSearchHit(&top, SearchHit{Shard: sh, Seq: seq, Path: p, Rank: -score}, limit)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := []SearchHit(top)
	sort.Slice(out, func(i, j int) bool { return isBetterSearchHit(out[i], out[j]) })
	return out, nil
}

package memindex

import (
	"context"
	"database/sql"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/shingle"
)

// HybridQuery configures 3-Signal Reciprocal Rank Fusion (Porter FTS5 + Code/Git Graph + Concept/Shingle Cosine).
// Set DeterministicMode (or MaxSeq > 0) for strict arXiv:2506.13246v1 §2 repeatability:
//   - MaxSeq bounds every retrieval arm to seq <= MaxSeq.
//   - Lexical scoring uses IDF-free stem coverage instead of corpus-shifting BM25.
//   - Live filesystem freshness overlays and mutable authority boosts are suppressed.
type HybridQuery struct {
	Query             string
	Shard             string
	ActiveFiles       []string
	CWD               string
	MaxSeq            int64
	DeterministicMode bool
	Limit             int
	Explain           bool
}

// ExpandEngineeringConcepts identifies engineering concept clusters activated by rawQuery.
func ExpandEngineeringConcepts(rawQuery string) ([]string, [][]string) {
	return shingle.ExpandEngineeringConcepts(rawQuery)
}

// ComputeShingleVec strips inline Vault `[!LOCK]` callouts and computes a 256-byte quantized int8 shingle vector.
func ComputeShingleVec(text string) []byte {
	return shingle.ComputeVec(stripInlineLockedCallouts(text))
}

func indexShinglesTx(ctx context.Context, tx *sql.Tx, shard string, seq int64, relPath, body string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM memory_shingles WHERE shard = ? AND seq = ?`, shard, seq); err != nil {
		return err
	}
	vec := ComputeShingleVec(relPath + "\n" + body)
	if len(vec) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx,
		`INSERT OR REPLACE INTO memory_shingles(shard, seq, path, vec, manifold_version) VALUES (?, ?, ?, ?, ?)`,
		shard, seq, strings.TrimSpace(relPath), vec, ShingleManifoldVersion(),
	)
	return err
}

func (idx *Index) queryFTSV2Raw(ctx context.Context, ftsExpr, shard string, maxSeq int64, limit int) ([]SearchHit, error) {
	if idx == nil || idx.db == nil || strings.TrimSpace(ftsExpr) == "" {
		return nil, nil
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()

	var sb strings.Builder
	var args []any
	sb.WriteString(`SELECT shard, seq, path, bm25(memory_docs_fts_v2) AS r FROM memory_docs_fts_v2 WHERE memory_docs_fts_v2 MATCH ?`)
	args = append(args, ftsExpr)
	if sp := strings.TrimSpace(shard); sp != "" {
		sb.WriteString(` AND shard = ?`)
		args = append(args, sp)
	}
	if maxSeq > 0 {
		sb.WriteString(` AND seq <= ?`)
		args = append(args, maxSeq)
	}
	sb.WriteString(` ORDER BY r ASC, shard ASC, seq DESC LIMIT ?`)
	args = append(args, limit)

	rows, err := rdb.QueryContext(ctx, sb.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SearchHit
	for rows.Next() {
		var h SearchHit
		if rows.Scan(&h.Shard, &h.Seq, &h.Path, &h.Rank) == nil {
			out = append(out, h)
		}
	}
	return out, rows.Err()
}

// SearchFTSV2 runs Porter-stemmed BM25 full-text search against memory_docs_fts_v2.
func (idx *Index) SearchFTSV2(ctx context.Context, query, shard string, limit int) ([]SearchHit, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}
	return idx.queryFTSV2Raw(ctx, buildFTSQueryFiltered(query, true), shard, 0, limit)
}

func formatFTSGroupOR(terms []string) string {
	parts := make([]string, 0, len(terms))
	for _, t := range terms {
		clean := strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
				return unicode.ToLower(r)
			}
			return -1
		}, t)
		if len(clean) >= 2 {
			parts = append(parts, `"`+clean+`"*`)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "(" + strings.Join(parts, " OR ") + ")"
}

func (idx *Index) searchConceptFTS(ctx context.Context, query, shard string, maxSeq int64, limit int) (intersectionHits []SearchHit, unionHits []SearchHit) {
	_, groups := ExpandEngineeringConcepts(query)
	if len(groups) == 0 {
		return nil, nil
	}
	var groupExprs []string
	for _, g := range groups {
		if expr := formatFTSGroupOR(g); expr != "" {
			groupExprs = append(groupExprs, expr)
		}
	}
	if len(groupExprs) == 0 {
		return nil, nil
	}

	seenAnd := make(map[string]bool)
	appendAnd := func(hits []SearchHit) {
		for _, h := range hits {
			k := h.Shard + "\x00" + strconv.FormatInt(h.Seq, 10)
			if !seenAnd[k] {
				seenAnd[k] = true
				intersectionHits = append(intersectionHits, h)
			}
		}
	}

	// Multi-cluster intersection: notes satisfying 2+ distinct activated engineering concepts simultaneously!
	if len(groupExprs) >= 2 {
		andExpr := strings.Join(groupExprs[:min(len(groupExprs), 3)], " AND ")
		if hits, err := idx.queryFTSV2Raw(ctx, andExpr, shard, maxSeq, limit); err == nil {
			appendAnd(hits)
		}
		if len(groupExprs) >= 3 && len(intersectionHits) < limit {
			for i := 0; i < 3; i++ {
				for j := i + 1; j < 3; j++ {
					if hits, err := idx.queryFTSV2Raw(ctx, groupExprs[i]+" AND "+groupExprs[j], shard, maxSeq, limit); err == nil {
						appendAnd(hits)
					}
				}
			}
		}
	}
	if len(intersectionHits) > limit {
		intersectionHits = intersectionHits[:limit]
	}

	orExpr := strings.Join(groupExprs, " OR ")
	if hits, err := idx.queryFTSV2Raw(ctx, orExpr, shard, maxSeq, limit); err == nil {
		unionHits = hits
	}
	return intersectionHits, unionHits
}

func (idx *Index) searchShingleCosine(ctx context.Context, query, shard string, maxSeq int64, limit int) ([]SearchHit, error) {
	if idx == nil || idx.db == nil {
		return nil, nil
	}
	qVec := ComputeShingleVec(query)
	if len(qVec) == 0 {
		return nil, nil
	}
	mv := ShingleManifoldVersion()

	rdb, unlock := idx.db.ReadConn()
	defer unlock()

	// Stream ALL matching vectors in the current manifold_version through a bounded top-k heap
	// (zero LIMIT 4000 silent eviction; zero cross-version distance mixing).
	var sb strings.Builder
	var args []any
	sb.WriteString(`SELECT shard, seq, path, vec FROM memory_shingles WHERE manifold_version = ?`)
	args = append(args, mv)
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
	defer rows.Close()

	var top shingleMinHeap
	for rows.Next() {
		var sh, p string
		var seq int64
		var vec []byte
		if rows.Scan(&sh, &seq, &p, &vec) != nil {
			continue
		}
		cos := shingle.CosineInt8(qVec, vec)
		if cos >= 0.28 {
			pushTopKSearchHit(&top, SearchHit{
				Shard:           sh,
				Seq:             seq,
				Path:            p,
				Rank:            -cos,
				ManifoldVersion: mv,
			}, limit)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	hits := []SearchHit(top)
	sort.Slice(hits, func(i, j int) bool { return isBetterSearchHit(hits[i], hits[j]) })
	return hits, nil
}

type hybridFusedDoc struct {
	shard   string
	seq     int64
	path    string
	score   float64
	signals []HybridSignal
}

func (idx *Index) collectHybridFusedDocs(ctx context.Context, q HybridQuery, wsFiles []string, candLimit int) map[string]*hybridFusedDoc {
	const rrfK = 60.0
	docs := make(map[string]*hybridFusedDoc)
	fuse := func(hits []SearchHit, weight float64, kind, fallbackDetail string) {
		for rankIdx, h := range hits {
			key := h.Shard + "\x00" + strconv.FormatInt(h.Seq, 10)
			d, ok := docs[key]
			if !ok {
				d = &hybridFusedDoc{shard: h.Shard, seq: h.Seq, path: h.Path}
				docs[key] = d
			} else if d.path == "" && h.Path != "" {
				d.path = h.Path
			}
			contrib := weight / (rrfK + float64(rankIdx+1))
			d.score += contrib
			det := h.Detail
			if det == "" {
				det = fallbackDetail
			}
			d.signals = append(d.signals, HybridSignal{Kind: kind, Detail: det, Score: contrib})
		}
	}

	queryText := strings.TrimSpace(q.Query)
	mv := ShingleManifoldVersion()
	deterministic := q.DeterministicMode || q.MaxSeq > 0
	if queryText != "" {
		if deterministic {
			if lexHits, err := idx.searchFTSV2Deterministic(ctx, queryText, q.Shard, q.MaxSeq, candLimit); err == nil {
				fuse(lexHits, 1.20, "lexical_det", "manifold:"+mv)
			}
		} else if lexHits, err := idx.SearchFTSV2(ctx, queryText, q.Shard, candLimit); err == nil {
			fuse(lexHits, 1.20, "bm25", "")
		}
		cIDs, _ := ExpandEngineeringConcepts(queryText)
		cLabel := strings.Join(cIDs, ",")
		if deterministic {
			// Deterministic mode uses concept/shingle projection without IDF-shifting BM25.
			if shingleHits, err := idx.searchShingleCosine(ctx, queryText, q.Shard, q.MaxSeq, candLimit); err == nil {
				fuse(shingleHits, 1.45, "shingle_cosine", "manifold:"+mv)
			}
		} else {
			andHits, orHits := idx.searchConceptFTS(ctx, queryText, q.Shard, q.MaxSeq, candLimit)
			fuse(andHits, 1.45, "concept_and", cLabel)
			fuse(orHits, 0.85, "concept_or", cLabel)
			if shingleHits, err := idx.searchShingleCosine(ctx, queryText, q.Shard, q.MaxSeq, candLimit); err == nil {
				fuse(shingleHits, 0.95, "shingle_cosine", "manifold:"+mv)
			}
		}
	}
	if queryText != "" || len(wsFiles) > 0 {
		if codeHits, err := idx.SearchByCodeAnchorsAt(ctx, q.Shard, queryText, wsFiles, q.MaxSeq, candLimit); err == nil && len(codeHits) > 0 {
			codeWeight := 1.15
			if -codeHits[0].Rank >= 2.5 {
				codeWeight = 1.65
			}
			fuse(codeHits, codeWeight, "code_anchor", "")
		}
	}
	return docs
}

// SearchHybridRRF fuses Porter FTS5 BM25 (or IDF-free lexical overlap in DeterministicMode/MaxSeq),
// Code/Git anchors, and versioned Concept/Shingle cosine via RRF (k=60).
func (idx *Index) SearchHybridRRF(ctx context.Context, q HybridQuery) ([]SearchHit, error) {
	if idx == nil || idx.db == nil {
		return nil, nil
	}
	mv := ShingleManifoldVersion()
	deterministic := q.DeterministicMode || q.MaxSeq > 0
	limit := min(max(q.Limit, 1), 200)
	if q.Limit <= 0 {
		limit = 20
	}
	candLimit := min(max(limit*3, 24), 120)
	wsFiles := q.ActiveFiles
	if !deterministic && len(wsFiles) == 0 && strings.TrimSpace(q.CWD) != "" {
		wsFiles = InspectGitWorkspaceAnchors(q.CWD)
	}
	docs := idx.collectHybridFusedDocs(ctx, q, wsFiles, candLimit)
	if len(docs) == 0 {
		return nil, nil
	}
	if !deterministic && strings.TrimSpace(q.CWD) != "" && strings.TrimSpace(q.Shard) != "" {
		_ = idx.BindSpaceRepoRoot(ctx, q.Shard, q.CWD)
	}
	out := make([]SearchHit, 0, len(docs))
	for _, d := range docs {
		out = append(out, SearchHit{Shard: d.shard, Seq: d.seq, Path: d.path, Rank: -d.score, ManifoldVersion: mv, Signals: d.signals})
	}
	sort.Slice(out, func(i, j int) bool { return isBetterSearchHit(out[i], out[j]) })
	if !deterministic {
		checkN := min(len(out), max(limit*2, 16))
		demoted := false
		for i := range checkN {
			fr := idx.EvaluateNoteFreshness(ctx, out[i].Shard, out[i].Seq, 0, q.CWD)
			if fr.Status == FreshnessStale {
				out[i].Rank *= 0.25
				out[i].Signals = append(out[i].Signals, HybridSignal{Kind: "freshness_demotion", Detail: "stale_missing_files", Score: -0.75})
				demoted = true
			}
			if aSeq := fragstore.GetAuthorityConflictSeq(ctx, idx.db, out[i].Shard, out[i].Seq); aSeq > 0 {
				out[i].Rank *= 0.30
				out[i].Signals = append(out[i].Signals, HybridSignal{Kind: "authority_demotion", Detail: "conflicts_authority#" + strconv.FormatInt(aSeq, 10), Score: -0.70})
				demoted = true
			} else if fragstore.IsAuthorityFragment(ctx, idx.db, out[i].Shard, out[i].Seq) {
				out[i].Rank *= 1.35 // Rank is negative; boost Authority Fragments above uncorroborated notes
				demoted = true
			}
		}
		if demoted {
			sort.Slice(out, func(i, j int) bool { return isBetterSearchHit(out[i], out[j]) })
		}
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

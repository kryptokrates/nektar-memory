package memindex

import (
	"github.com/kryptokrates/nektar-core/store"
)

// HybridSignal describes one retrieval arm's contribution to a fused Recall hit.
type HybridSignal struct {
	Kind   string  `json:"kind"`
	Detail string  `json:"detail,omitempty"`
	Score  float64 `json:"score"`
}

// DominantMatchMode derives a concrete match mode label from recorded hybrid signals.
func DominantMatchMode(signals []HybridSignal) string {
	if len(signals) == 0 {
		return "fts5"
	}
	positiveArms := 0
	bestKind, bestScore := "fts5", -1.0
	for _, s := range signals {
		if s.Kind == "freshness_demotion" || s.Kind == "authority_demotion" {
			continue
		}
		positiveArms++
		if s.Score > bestScore {
			bestScore, bestKind = s.Score, s.Kind
		}
	}
	if positiveArms >= 2 {
		return "hybrid_rrf"
	}
	switch bestKind {
	case "code_anchor":
		return "code_anchor"
	case "concept_and", "concept_or":
		return "concept_cluster"
	case "shingle_cosine":
		return "shingle_cosine"
	default:
		return "fts5"
	}
}

// StoreDB returns the underlying shared SQLite WAL pool.
func (idx *Index) StoreDB() *store.DB {
	if idx == nil {
		return nil
	}
	return idx.db
}

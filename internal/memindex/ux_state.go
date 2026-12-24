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

// StoreDB returns the underlying shared SQLite WAL pool.
func (idx *Index) StoreDB() *store.DB {
	if idx == nil {
		return nil
	}
	return idx.db
}

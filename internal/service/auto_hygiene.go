package service

import (
	"context"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/spacesync"
)

type HygieneSummaryReport = spacesync.HygieneSummaryReport

func (a *App) attachAutoSupersessionEdges(ctx context.Context, clientID string, in *memengine.RememberInput) []int64 {
	if a == nil {
		return nil
	}
	return spacesync.AttachAutoSupersessionEdges(ctx, a.Engine, a.DB, a.Index, clientID, in)
}

func (a *App) pruneSupersededFromIndex(ctx context.Context, shard string, seqs []int64) {
	if a == nil {
		return
	}
	spacesync.PruneSupersededFromIndex(ctx, a.Index, shard, seqs)
}

func (a *App) HygieneSummary(ctx context.Context) (*HygieneSummaryReport, error) {
	if a == nil {
		return &HygieneSummaryReport{}, nil
	}
	return spacesync.HygieneSummary(ctx, a.Engine, a.DB, a.Index)
}

package service

import (
	"context"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/spacesync"
)

type (
	HygieneSummaryReport = spacesync.HygieneSummaryReport
	SpaceCounts          = spacesync.SpaceCounts
	SpaceNotesStats      = spacesync.SpaceNotesStats
	ClientSpaceGrant     = spacesync.ClientSpaceGrant
)

func (a *App) ListClientSpaceGrants() map[string]ClientSpaceGrant {
	return spacesync.ListClientSpaceGrants(a.DB)
}
func (a *App) SetClientSpaceGrant(clientID string, spaces []string) (ClientSpaceGrant, error) {
	return spacesync.SetClientSpaceGrant(context.Background(), a.Engine, clientID, spaces)
}
func (a *App) filterClientSpaces(clientID string, ownerView bool, spaces []string) []string {
	return spacesync.FilterClientAllowedSpaces(a.DB, clientID, ownerView, spaces)
}
func (a *App) clientAllowsSpace(clientID, space string, ownerView bool) bool {
	return spacesync.ClientAllowsSpace(a.DB, clientID, space, ownerView)
}

// ClientAllowsSpace reports whether a non-owner client grant permits access to space.
func (a *App) ClientAllowsSpace(clientID, space string) bool {
	return a.clientAllowsSpace(clientID, space, false)
}
func (a *App) attachAutoSupersessionEdges(ctx context.Context, clientID string, in *memengine.RememberInput) []int64 {
	return spacesync.AttachAutoSupersessionEdges(ctx, a.Engine, a.DB, a.Index, clientID, in)
}
func (a *App) pruneSupersededFromIndex(ctx context.Context, shard string, seqs []int64) {
	spacesync.PruneSupersededFromIndex(ctx, a.Index, shard, seqs)
}
func (a *App) HygieneSummary(ctx context.Context) (*HygieneSummaryReport, error) {
	return spacesync.HygieneSummary(ctx, a.Engine, a.DB, a.Index)
}
func (a *App) AllSpaceCounts(ctx context.Context) map[string]SpaceCounts {
	return spacesync.ComputeAllSpaceCounts(ctx, a.DB)
}
func (a *App) SpaceNotesStats(ctx context.Context, space string, readable []memengine.RecalledFragment) SpaceNotesStats {
	return spacesync.ComputeSpaceNotesStats(ctx, a.Engine, a.DB, a.Port, space, readable)
}

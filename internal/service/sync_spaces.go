package service

import (
	"context"
	"errors"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/spacesync"
)

type SyncSpaceHead = spacesync.SyncSpaceHead
type SpaceSyncExportPayload = spacesync.SpaceSyncExportPayload

func (a *App) ListSyncableSpaces(ctx context.Context) ([]SyncSpaceHead, error) {
	if a == nil {
		return nil, errors.New("service: memory engine unavailable")
	}
	return spacesync.ListSyncableSpaces(ctx, a.Engine, a.DB, a.Index)
}

func (a *App) ExportSpaceSyncCapsule(ctx context.Context, space, sinceCommit string, includeLockedVault bool) (*SpaceSyncExportPayload, error) {
	if a == nil {
		return nil, errors.New("service: memory engine unavailable")
	}
	return spacesync.ExportSpaceSyncCapsule(ctx, a.Engine, space, sinceCommit, includeLockedVault)
}

func (a *App) ImportSpaceSyncCapsule(ctx context.Context, space string, rawCap []byte, domains map[string]string, includeLockedVault bool) (*memengine.CapsuleImportResult, error) {
	if a == nil {
		return nil, errors.New("service: memory engine unavailable")
	}
	return spacesync.ImportSpaceSyncCapsule(ctx, spacesync.SpaceSyncImportInput{
		Engine:             a.Engine,
		DB:                 a.DB,
		Index:              a.Index,
		Space:              space,
		RawCap:             rawCap,
		Domains:            domains,
		IncludeLockedVault: includeLockedVault,
	})
}

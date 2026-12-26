package service

import (
	"context"
	"errors"
	"strings"

	"github.com/kryptokrates/nektar-core/memengine"

	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/kryptokrates/nektar-memory/internal/spacesync"
)

// SpaceTreeView is a GitHub-style snapshot of a Space: current files plus recent "who edited what" history.
type SpaceTreeView = spacesync.SpaceTreeView

// SpaceTree returns the current file tree and recent edit history of space.
func (a *App) SpaceTree(ctx context.Context, space, branch string, maxEdits int) (*SpaceTreeView, error) {
	if a == nil {
		return nil, errors.New("service: unavailable")
	}
	return spacesync.BuildSpaceTree(ctx, spacesync.SpaceTreeDeps{Engine: a.Engine, DB: a.DB, Index: a.Index}, space, branch, maxEdits)
}

// ReadLockedSpaceFile decrypts a Vault Access Level file of the Space tree for the local owner in RAM only,
// enforcing the optional Rules unseal gate and recording the access in the vault audit log.
func (a *App) ReadLockedSpaceFile(ctx context.Context, space, branch, relPath string) (*SpaceFileView, error) {
	if a == nil || a.Engine == nil {
		return nil, errors.New("service: unavailable")
	}
	sp := strings.TrimSpace(space)
	if a.Judge != nil && a.Judge.PolicyGateEnabled() {
		if _, err := a.Judge.CheckPolicyGate(ctx, "unseal", "owner", sp, relPath); err != nil {
			return nil, err
		}
	}
	view, err := a.ReadSpaceFile(ctx, sp, branch, "", relPath, true)
	if err != nil {
		return nil, err
	}
	if view.Level >= memengine.LockedNoteLevel && a.Index != nil {
		_ = a.Index.RecordAccess(ctx, memindex.AccessLogRecord{Client: "owner", Op: "unseal", Shard: sp, Tool: "space_reader"})
		_ = a.Index.RecordVaultAudit(ctx, memindex.VaultAuditEntry{
			Event: "vault_item_read", Actor: "owner", Space: sp, Target: sp + ":" + view.Path, Outcome: "in_ram",
		})
	}
	return view, nil
}

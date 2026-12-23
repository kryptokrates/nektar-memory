package judgebridge

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

// ErrSyncNotPaired is returned when an MCP caller attempts to trigger sync before pairing devices via CLI.
var ErrSyncNotPaired = errors.New("multi-device sync is not paired yet (pair devices from a terminal with `nektar sync pair` and `nektar sync join`)")

// SyncStatus queries GET /v1/sync/status on the co-located Nektar daemon (:18420).
func (c *Client) SyncStatus(ctx context.Context) (map[string]any, error) {
	if c == nil {
		return map[string]any{
			"ok":        false,
			"connected": false,
			"paired":    false,
			"hint":      "Start the local Nektar engine (`nektar up`) to inspect multi-device sync status.",
		}, nil
	}
	base, _, _, _, _, _ := c.snapshotTransport()
	if base == "" {
		return map[string]any{
			"ok":        false,
			"connected": false,
			"paired":    false,
			"hint":      "Start the local Nektar engine (`nektar up`) to inspect multi-device sync status.",
		}, nil
	}
	var out map[string]any
	if err := c.doJSON(ctx, http.MethodGet, "/v1/sync/status", nil, &out); err != nil {
		return nil, fmt.Errorf("sync status unavailable: %w (hint: verify `nektar up` is running)", err)
	}
	if out == nil {
		out = map[string]any{"ok": true, "paired": false}
	}
	if _, hasTop := out["paired"]; !hasTop {
		out["paired"] = syncStatusPaired(out)
	}
	return out, nil
}

func syncStatusPaired(out map[string]any) bool {
	if p, ok := out["paired"].(bool); ok {
		return p
	}
	if st, ok := out["status"].(map[string]any); ok {
		if p, ok := st["paired"].(bool); ok {
			return p
		}
	}
	return false
}

// TriggerPairedSync triggers an immediate sync cycle across ALREADY-paired devices via POST /v1/sync/now.
// Device pairing and revocation remain strictly CLI/operator-only and are never exposed here.
func (c *Client) TriggerPairedSync(ctx context.Context) (map[string]any, error) {
	st, err := c.SyncStatus(ctx)
	if err != nil {
		return nil, err
	}
	if !syncStatusPaired(st) {
		return nil, ErrSyncNotPaired
	}
	var out map[string]any
	if err := c.doJSON(ctx, http.MethodPost, "/v1/sync/now", map[string]any{}, &out); err != nil {
		return nil, fmt.Errorf("sync trigger failed: %w", err)
	}
	return out, nil
}

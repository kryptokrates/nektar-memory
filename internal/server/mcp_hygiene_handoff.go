package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kryptokrates/nektar-core/bstack"

	"github.com/kryptokrates/nektar-memory/internal/dock"
	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func registerHygieneMCPTool(srv *mcp.Server, app *service.App, clientID string) {
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "hygiene",
		Title:       "Memory Health & Hygiene",
		Description: "Inspect memory health, drift, undo queue, secret-free audit logs, Secret Door (`bsecret://`) handles, connected clients, and paired multi-device sync. Actions: `summary` (), `verify_workspace` (cwd?, space?), `undo` (captureId?), `list_undo` (), `confirm` (space, seq), `refute` (space, seq, message), `forget` (space, seq), `consolidate` (space, branch?), `audit` (space?, limit?), `doors` (space?), `clients` (), `sync` (trigger?=false).",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: new(true),
			IdempotentHint:  false,
			OpenWorldHint:   new(false),
		},
		InputSchema: compactHygieneToolSchema(),
	}, func(ctx context.Context, mcpReq *mcp.CallToolRequest, args brainActionArgs) (*mcp.CallToolResult, any, error) {
		out, err := execHygieneAction(ctx, app, effectiveMCPClientID(mcpReq, clientID), args)
		if err != nil {
			return nil, nil, wrapMCPErrorHint("hygiene", args.Action, err)
		}
		return jsonToolResult(out)
	})
}

func execHygieneAction(ctx context.Context, app *service.App, clientID string, args brainActionArgs) (any, error) {
	act := strings.ToLower(strings.TrimSpace(args.Action))
	sp := args.effectiveSpace()
	switch act {
	case "", "summary":
		repos, _ := app.Engine.ListRepos(ctx)
		out := map[string]any{"judge": app.Judge.Health(ctx), "spaceCount": len(repos), "spaces": repos}
		if hyg, err := app.HygieneSummary(ctx); err == nil && hyg != nil {
			out["hygiene"] = hyg
		}
		return out, nil
	case "verify_workspace":
		return app.VerifyWorkspaceMemory(ctx, args.CWD, sp)
	case "list_undo":
		items := app.ListPendingUndo()
		if items == nil {
			items = []service.PendingUndoItem{}
		}
		return map[string]any{"ok": true, "count": len(items), "items": items}, nil
	case "undo":
		return app.UndoPendingCapture(ctx, args.CaptureID)
	case "confirm":
		if err := app.ConfirmNote(ctx, clientID, sp, args.Seq); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "space": sp, "seq": args.Seq, "status": "owner_confirmed"}, nil
	case "refute":
		reason := firstNonEmptyMCP(args.Message, args.Text)
		return app.Supersede(ctx, clientID, sp, args.Seq, "", reason)
	case "forget":
		if fragstore.IsAuthorityFragment(ctx, app.DB, sp, args.Seq) && clientID != "owner" && clientID != "cli" {
			return nil, fmt.Errorf("DENIED: non-owner %q cannot delete Pinned Rule fragment %s#%d", clientID, sp, args.Seq)
		}
		if err := app.EnforcePrimarySourceMutationGuard(ctx, clientID, sp, args.Seq, "forget"); err != nil {
			return nil, err
		}
		if app.Judge != nil && app.Judge.PolicyGateEnabled() {
			if _, gErr := app.Judge.CheckPolicyGate(ctx, "forget", clientID, sp, fmt.Sprintf("seq:%d", args.Seq)); gErr != nil {
				return nil, gErr
			}
		}
		if err := app.Engine.Forget(ctx, sp, args.Seq); err != nil {
			return nil, err
		}
		_ = app.Index.DeleteFragment(ctx, sp, args.Seq)
		return map[string]any{"ok": true, "space": sp, "seq": args.Seq}, nil
	case "defense_digest":
		return app.BuildDefenseDigest(ctx, sp, args.Limit)
	case "ruled_out_candidates":
		items, cErr := app.ListRuledOutCandidates(ctx, sp, args.Limit)
		if cErr != nil {
			return nil, cErr
		}
		return map[string]any{"ok": true, "space": sp, "count": len(items), "candidates": items}, nil
	case "consolidate":
		return app.ConsolidateSpace(ctx, sp, args.Branch, 0)
	case "audit":
		return buildSecretFreeAuditDigest(ctx, app, sp, args.Limit)
	case "doors":
		return listSecretFreeDoorHandles(app, sp), nil
	case "clients":
		return listConnectedDockClients(ctx, app), nil
	case "sync":
		if args.Trigger {
			return app.Judge.TriggerPairedSync(ctx)
		}
		return app.Judge.SyncStatus(ctx)
	default:
		return nil, fmt.Errorf("unsupported hygiene action %q", args.Action)
	}
}

func buildSecretFreeAuditDigest(ctx context.Context, app *service.App, space string, limit int) (map[string]any, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	if app == nil || app.Index == nil {
		return map[string]any{"ok": true, "accessLog": []any{}, "vaultAudit": []any{}}, nil
	}
	access, err := app.Index.ListAccessLog(ctx, limit)
	if err != nil {
		return nil, err
	}
	vaultEv, err := app.Index.ListVaultAudit(ctx, space, limit)
	if err != nil {
		return nil, err
	}
	failures, _ := app.Index.TransitionFailureMatrix(ctx, space)
	return map[string]any{
		"ok":            true,
		"space":         space,
		"accessCount":   len(access),
		"accessLog":     access,
		"vaultCount":    len(vaultEv),
		"vaultAudit":    vaultEv,
		"failureMatrix": failures,
	}, nil
}

func listConnectedDockClients(ctx context.Context, app *service.App) map[string]any {
	home, _ := os.UserHomeDir()
	statuses := dock.DetectAll(home)
	if app != nil && app.Index != nil {
		if sigs, err := app.Index.ClientSignals(ctx); err == nil && len(sigs) > 0 {
			byID := make(map[string]memindex.ClientSignal, len(sigs))
			for _, sig := range sigs {
				byID[sig.Client] = sig
			}
			for i := range statuses {
				if sig, ok := byID[statuses[i].ID]; ok {
					statuses[i].LastSeenAt = sig.LastSeenAt
					statuses[i].Calls = sig.Sessions
					statuses[i].Health = dock.RecomputeClientHealth(statuses[i])
				}
			}
		}
	}
	return map[string]any{"ok": true, "count": len(statuses), "clients": statuses}
}

type mcpDoorHandleSummary struct {
	Name      string   `json:"name"`
	URI       string   `json:"uri"`
	Kind      string   `json:"kind,omitempty"`
	Scope     []string `json:"scope,omitempty"`
	GrantMode string   `json:"grantMode,omitempty"`
	Stale     bool     `json:"stale"`
	Why       string   `json:"why,omitempty"`
}

func listSecretFreeDoorHandles(app *service.App, rawVault string) map[string]any {
	vault := firstNonEmptyMCP(rawVault, "brain")
	if app == nil || app.DB == nil || app.Port == nil {
		return map[string]any{"vault": vault, "count": 0, "handles": []mcpDoorHandleSummary{}}
	}
	st := doors.NewManager(app.DB, app.Port, bstack.NewGroupRegistry()).Status(vault)
	if st == nil || len(st.Doors) == 0 {
		return map[string]any{"vault": vault, "count": 0, "handles": []mcpDoorHandleSummary{}}
	}
	out := make([]mcpDoorHandleSummary, 0, len(st.Doors))
	for _, d := range st.Doors {
		out = append(out, mcpDoorHandleSummary{
			Name:      d.Name,
			URI:       d.URI,
			Kind:      d.Kind,
			Scope:     d.Scope,
			GrantMode: d.GrantMode,
			Stale:     d.Stale,
			Why:       d.Why,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return map[string]any{"vault": vault, "epoch": st.Epoch, "count": len(out), "handles": out}
}

func wrapMCPErrorHint(toolName, action string, err error) error {
	if err == nil || strings.Contains(err.Error(), "hint:") {
		return err
	}
	msg := err.Error()
	low := strings.ToLower(msg)
	switch {
	case errors.Is(err, service.ErrNoPendingUndo) || strings.Contains(low, "no pending"):
		return fmt.Errorf("%w (hint: call hygiene(action=\"list_undo\") to check active grace-window captures, or hygiene(action=\"forget\", space=\"...\", seq=N) for committed notes)", err)
	case strings.Contains(low, "policy gate"):
		return fmt.Errorf("%w (hint: this action was blocked by an active Rules rule; inspect rules(action=\"schema\") or ensure `nektar up` is running)", err)
	case strings.Contains(low, "unsupported") && strings.Contains(low, "action"):
		return fmt.Errorf("%w (hint: check %s tool description for valid `action` names)", err, toolName)
	case strings.Contains(low, "not found") && toolName == "spaces":
		return fmt.Errorf("%w (hint: call spaces(action=\"list\") to view existing Spaces or spaces(action=\"branches\", space=\"...\") for branches)", err)
	default:
		if action != "" {
			return fmt.Errorf("%s(%s): %w", toolName, action, err)
		}
		return err
	}
}

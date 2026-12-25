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
	"github.com/kryptokrates/nektar-core/memengine"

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
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args brainActionArgs) (*mcp.CallToolResult, any, error) {
		out, err := execHygieneAction(ctx, app, clientID, args)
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

func registerHandoffMCPTool(srv *mcp.Server, app *service.App, clientID string) {
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "handoff",
		Title:       "PR Proofs & Session Handoff",
		Description: "Create GitHub PR proofs, cross-agent session packets, Rules promotions, and scoped Handoff Keys (use `verify` to verify any token or PR proof Markdown). Actions: `pr_proof` (space?, seq?|sessionId?, text?, dryRun?), `share` (space, seq?|sessionId?|text?, recipientPubHex?, paymentCommitment?, dryRun?), `adopt` (cardSource, space?, branch?, offline?), `boot_packet` (space?), `paste_packet` (space?, branch?, query?), `handoff_review` (space, text, branch?), `promote_to_judge` (space, path?, targetSpace?), `issue_keyring` (space, zone?=public|working_memory, minEpoch?, maxEpoch?), `list_keyrings` (space), `revoke_keyring` (space, clearanceRoot, rotateEpoch?), `simulate_view` (space, viewerKind?, clearanceRoot?, query?, zone?), `rotate_epoch` (space).",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: new(false),
			IdempotentHint:  false,
			OpenWorldHint:   new(true),
		},
		InputSchema: compactHandoffToolSchema(),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args brainActionArgs) (*mcp.CallToolResult, any, error) {
		out, err := execHandoffAction(ctx, app, clientID, args)
		if err != nil {
			return nil, nil, wrapMCPErrorHint("handoff", args.Action, err)
		}
		return jsonToolResult(out)
	})
}

func execHandoffAction(ctx context.Context, app *service.App, clientID string, args brainActionArgs) (any, error) {
	act := strings.ToLower(strings.TrimSpace(args.Action))
	sp := args.effectiveSpace()
	switch act {
	case "share", "share_preview":
		return app.Share(ctx, service.ShareRequest{
			Space:             sp,
			Branch:            args.Branch,
			SessionID:         args.SessionID,
			Seq:               args.Seq,
			Text:              firstNonEmptyMCP(args.Text, args.Message),
			DryRun:            args.DryRun || act == "share_preview",
			RecipientPubHex:   strings.TrimSpace(firstNonEmptyMCP(args.RecipientPubHex, args.To)),
			PaymentCommitment: strings.TrimSpace(args.PaymentCommitment),
		})
	case "adopt":
		return app.AdoptMemoryPacket(ctx, service.AdoptRequest{
			Source:  args.CardSource,
			Space:   sp,
			Branch:  args.Branch,
			Offline: args.Offline,
		})
	case "boot_packet":
		return app.BuildSessionBootPacket(ctx, sp, 1800)
	case "paste_packet":
		return app.BuildBrainPastePacket(ctx, sp, args.Branch, "", firstNonEmptyMCP(args.Query, args.Message))
	case "handoff_review":
		return app.ReviewAndCommitHandoff(ctx, clientID, sp, args.Branch, firstNonEmptyMCP(args.Text, args.Message), false, args.AutoAnchor)
	case "promote_to_judge":
		targetSp := firstNonEmptyMCP(args.TargetSpace, args.Ledger, sp)
		if args.Seq > 0 {
			return app.PromoteFragmentToActiveLaw(ctx, clientID, service.PromoteActiveLawInput{
				Space: sp, Seq: args.Seq, TargetSpace: targetSp,
				TemplateKind: args.TemplateKind, TargetPattern: args.TargetPattern,
			})
		}
		res, extracted, err := app.SyncMarkdownFactsToJudgeExt(ctx, sp, args.Path, targetSp, false)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "space": sp, "targetSpace": targetSp, "extracted": extracted, "result": res}, nil
	case "list_keyrings":
		items := fragstore.ListIssuedKeyRings(ctx, app.DB, sp)
		if items == nil {
			items = []fragstore.IssuedKeyRingMeta{}
		}
		return map[string]any{"ok": true, "space": sp, "count": len(items), "keyrings": items}, nil
	case "revoke_keyring":
		rot := true
		if args.RotateEpoch != nil {
			rot = *args.RotateEpoch
		}
		return app.RevokeScopedBrainKeyRing(ctx, clientID, sp, args.ClearanceRoot, rot)
	case "simulate_view":
		return app.SimulateView(ctx, service.ViewAsRequest{
			Space: sp, ViewerKind: firstNonEmptyMCP(args.ViewerKind, "agent"),
			ClientID: firstNonEmptyMCP(args.ViewerClientID, clientID), ClearanceRoot: args.ClearanceRoot,
			Query: args.Query, Domain: args.Domain, Zone: args.Zone, Limit: args.Limit,
		})
	case "issue_keyring":
		pubOnly, err := resolveHandoffZonePublicOnly(args.Zone, args.PublicOnly)
		if err != nil {
			return nil, err
		}
		return app.IssueScopedBrainKeyRing(ctx, service.ScopedBrainKeyRingInput{
			Space:      sp,
			PublicOnly: pubOnly,
			MinEpoch:   args.MinEpoch,
			MaxEpoch:   args.MaxEpoch,
		})
	case "rotate_epoch":
		ep, err := app.RotateSpaceEpoch(sp)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "space": sp, "newEpoch": ep}, nil
	default:
		return nil, fmt.Errorf("unsupported handoff action %q", args.Action)
	}
}

func resolvePlainZoneToLevel(rawZone string, legacyPublic, legacyLocked bool) (level int, isPublic bool, err error) {
	z := strings.ToLower(strings.TrimSpace(rawZone))
	switch z {
	case "":
		if legacyLocked {
			return memengine.LockedNoteLevel, false, nil
		}
		if legacyPublic {
			return 0, true, nil
		}
		return memengine.DefaultPrivateNoteLevel, false, nil
	case "public":
		return 0, true, nil
	case "working_memory", "working-memory", "working", "private":
		return memengine.DefaultPrivateNoteLevel, false, nil
	case "locked_vault", "locked-vault", "locked", "vault":
		return memengine.LockedNoteLevel, false, nil
	default:
		return 0, false, fmt.Errorf("invalid zone %q (hint: use \"public\", \"working_memory\", or \"locked_vault\")", rawZone)
	}
}

func resolveHandoffZonePublicOnly(rawZone string, legacyPublicOnly bool) (bool, error) {
	z := strings.ToLower(strings.TrimSpace(rawZone))
	switch z {
	case "":
		return legacyPublicOnly, nil
	case "public":
		return true, nil
	case "working_memory", "working-memory", "working":
		return false, nil
	case "locked_vault", "locked-vault", "locked", "vault":
		return false, errors.New("locked vault secrets can never be exported in Handoff Keys or .zip archives (hint: use zone=\"public\" or zone=\"working_memory\")")
	default:
		return false, fmt.Errorf("invalid zone %q (hint: use \"public\" or \"working_memory\")", rawZone)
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
		// Strictly omit VerifyCmd (operator terminal only) and never touch sealed secret values.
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

func compactRememberToolSchema() map[string]any {
	return map[string]any{
		"type":     "object",
		"required": []string{"text"},
		"properties": map[string]any{
			"text":          map[string]any{"type": "string", "description": "Markdown fragment text to save"},
			"space":         map[string]any{"type": "string", "description": "Space name (default: personal)"},
			"zone":          map[string]any{"type": "string", "enum": []string{"public", "working_memory", "locked_vault"}, "description": "Access Zone (default: working_memory)"},
			"domain":        map[string]any{"type": "string", "description": "Optional lattice domain tag (e.g. auth, billing, infra)"},
			"path":          map[string]any{"type": "string", "description": "Optional .md path inside the Space"},
			"branch":        map[string]any{"type": "string", "description": "Git branch (default: main)"},
			"supersedes":    map[string]any{"type": "integer", "description": "Optional `seq` of an earlier fragment to supersede append-only"},
			"cwd":           map[string]any{"type": "string", "description": "Optional workspace path to bind <2ms live code-drift checks"},
			"origin":        map[string]any{"type": "string", "description": "Optional write channel (local|web|telegram|discord|cron|import)"},
			"dryRun":        map[string]any{"type": "boolean", "description": "Preview [!LOCK] siphons, Secret Door swaps, and PolicyDAG verdict with 0 mutations"},
			"exclude":       map[string]any{"type": "boolean", "description": "Save a durable Ruled Out (::EXCLUDE) card so future sessions do not repeat a rejected idea"},
			"excludeReason": map[string]any{"type": "string", "description": "Why this idea was ruled out (required when exclude=true)"},
			"useInstead":    map[string]any{"type": "string", "description": "Optional preferred alternative when exclude=true"},
			"allProjects":   map[string]any{"type": "boolean", "description": "Save Ruled Out card across all projects (personal Space)"},
			"commitMessage": map[string]any{"type": "string"},
		},
	}
}

func compactRecallToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"query":           map[string]any{"type": "string", "description": "Search query"},
			"space":           map[string]any{"type": "string", "description": "Space name (omit to search across all Spaces)"},
			"domain":          map[string]any{"type": "string", "description": "Optional lattice domain filter"},
			"since":           map[string]any{"type": "string", "description": "Optional lower time bound (7d, 24h, ISO date, or Unix sec)"},
			"until":           map[string]any{"type": "string", "description": "Optional upper time bound"},
			"explain":         map[string]any{"type": "boolean", "description": "Include per-arm RRF signal scores and secret-free suppression counts"},
			"ruledOutOnly":    map[string]any{"type": "boolean", "description": "Return only active durable Ruled Out (::EXCLUDE) cards"},
			"branch":          map[string]any{"type": "string", "description": "Git branch (default: main)"},
			"atCommit":        map[string]any{"type": "string", "description": "Optional commit hash or tag for time-travel recall"},
			"cwd":             map[string]any{"type": "string", "description": "Optional workspace path for <2ms live code-drift checks"},
			"limit":           map[string]any{"type": "integer"},
			"includeGraph":    map[string]any{"type": "boolean", "description": "Include 1-hop [[wikilinks]]"},
			"includeSessions": map[string]any{"type": "boolean"},
			"excludeStale":    map[string]any{"type": "boolean", "description": "Omit notes whose cited code files were deleted"},
			"anchoredOnly":    map[string]any{"type": "boolean", "description": "Require on-chain anchored notes only (omit unanchored local drafts)"},
		},
	}
}

func compactSpacesToolSchema() map[string]any {
	return map[string]any{
		"type":     "object",
		"required": []string{"action"},
		"properties": map[string]any{
			"action":      map[string]any{"type": "string", "enum": []string{"list", "fragments", "lineage", "explore", "pin_authority", "read", "log", "branches", "branch", "diff", "merge", "tag", "tags", "graph", "backlinks", "sessions", "promote_session", "ingest", "materialize"}},
			"space":       map[string]any{"type": "string", "description": "Space name"},
			"domain":      map[string]any{"type": "string", "description": "Optional domain filter (for fragments)"},
			"zone":        map[string]any{"type": "string", "description": "Optional Access Zone filter: public|working|vault (for fragments)"},
			"authority":   map[string]any{"type": "boolean", "description": "Pin/unpin fragment as a Pinned Rule (for pin_authority)"},
			"pinned":      map[string]any{"type": "boolean", "description": "Pin/unpin state (for pin_authority)"},
			"branch":      map[string]any{"type": "string", "description": "Target Git branch (default: main)"},
			"path":        map[string]any{"type": "string", "description": "File path in Space (for read/backlinks/promote_session)"},
			"from":        map[string]any{"type": "string", "description": "Base or incoming Git branch/commit (for branch/diff/merge)"},
			"to":          map[string]any{"type": "string", "description": "Target Git branch/commit (for diff)"},
			"folderPath":  map[string]any{"type": "string", "description": "Local folder path to import (for ingest)"},
			"outPath":     map[string]any{"type": "string", "description": "Destination folder path (for materialize)"},
			"format":      map[string]any{"type": "string", "enum": []string{"auto", "md", "txt", "llms-txt"}, "description": "Output format (for materialize)"},
			"atCommit":    map[string]any{"type": "string", "description": "Commit hash or tag (for read/tag/materialize)"},
			"strategy":    map[string]any{"type": "string", "description": "Conflict resolution: ours|theirs (for merge)"},
			"resolutions": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
			"tag":         map[string]any{"type": "string", "description": "Tag name (for tag)"},
			"message":     map[string]any{"type": "string", "description": "Commit/tag message"},
			"sessionId":   map[string]any{"type": "string", "description": "Captured session ID (for promote_session)"},
			"query":       map[string]any{"type": "string", "description": "Filter query (for sessions)"},
			"seq":         map[string]any{"type": "integer", "description": "Note seq (for backlinks)"},
			"force":       map[string]any{"type": "boolean"},
		},
	}
}

func compactHygieneToolSchema() map[string]any {
	return map[string]any{
		"type":     "object",
		"required": []string{"action"},
		"properties": map[string]any{
			"action":    map[string]any{"type": "string", "enum": []string{"summary", "defense_digest", "ruled_out_candidates", "verify_workspace", "undo", "list_undo", "confirm", "refute", "forget", "consolidate", "audit", "doors", "clients", "sync"}},
			"space":     map[string]any{"type": "string", "description": "Optional Space name (also selects the matching Secret Door namespace for action=doors)"},
			"seq":       map[string]any{"type": "integer", "description": "Note seq (for confirm/refute/forget)"},
			"message":   map[string]any{"type": "string", "description": "Reason when refuting an outdated note"},
			"cwd":       map[string]any{"type": "string", "description": "Workspace directory (for verify_workspace)"},
			"captureId": map[string]any{"type": "string", "description": "Optional capture ID from list_undo (omit to undo latest)"},
			"branch":    map[string]any{"type": "string", "description": "Branch name (for consolidate)"},
			"limit":     map[string]any{"type": "integer", "description": "Max entries for audit (default: 25)"},
			"trigger":   map[string]any{"type": "boolean", "description": "For action=sync: set true to trigger immediate sync across already-paired devices"},
		},
	}
}

func compactHandoffToolSchema() map[string]any {
	return map[string]any{
		"type":     "object",
		"required": []string{"action"},
		"properties": map[string]any{
			"action":               map[string]any{"type": "string", "enum": []string{"pr_proof", "share", "adopt", "boot_packet", "paste_packet", "handoff_review", "promote_to_judge", "issue_keyring", "list_keyrings", "revoke_keyring", "simulate_view", "rotate_epoch"}},
			"space":                map[string]any{"type": "string", "description": "Space name"},
			"zone":                 map[string]any{"type": "string", "enum": []string{"public", "working_memory"}, "description": "Max zone for Handoff Key export"},
			"branch":               map[string]any{"type": "string"},
			"seq":                  map[string]any{"type": "integer", "description": "Fragment seq (for pr_proof/share/promote_to_judge)"},
			"templateKind":         map[string]any{"type": "string", "description": "Rule template: auto|forbid_cmd|forbid_write|mangle"},
			"targetPattern":        map[string]any{"type": "string", "description": "Command/target substring or Mangle clause for promote_to_judge"},
			"clearanceRoot":        map[string]any{"type": "string", "description": "Handoff Key clearanceRoot (for revoke_keyring/simulate_view)"},
			"viewerKind":           map[string]any{"type": "string", "description": "owner|agent|untrusted|keyring (for simulate_view)"},
			"sessionId":            map[string]any{"type": "string", "description": "Session ID (for pr_proof/share)"},
			"text":                 map[string]any{"type": "string", "description": "Summary or handoff packet text"},
			"cardSource":        map[string]any{"type": "string", "description": "MemoryPacket file path (for adopt)"},
			"recipientPubHex":   map[string]any{"type": "string", "description": "Optional recipient compressed 66-hex BRC-100 pubkey for signed TransferHop (for share)"},
			"paymentCommitment": map[string]any{"type": "string", "description": "Optional sha256:<64-hex> blinded payment commitment for signed TransferHop (for share)"},
			"offline":           map[string]any{"type": "boolean", "description": "Skip online Overlay/SPV freshness check and import into quarantine (for adopt)"},
			"path":                 map[string]any{"type": "string", "description": "Optional Markdown path filter (for promote_to_judge)"},
			"targetSpace":          map[string]any{"type": "string", "description": "Optional destination Space for Rules (defaults to space, for promote_to_judge)"},
			"query":                map[string]any{"type": "string", "description": "Topic filter (for paste_packet)"},
			"minEpoch":             map[string]any{"type": "integer"},
			"maxEpoch":             map[string]any{"type": "integer"},
			"dryRun":               map[string]any{"type": "boolean"},
		},
	}
}

func compactILangToolSchema() map[string]any {
	return map[string]any{
		"type":     "object",
		"required": []string{"action"},
		"properties": map[string]any{
			"action":     map[string]any{"type": "string", "enum": []string{"manifest", "runtime", "full", "validate", "lookup", "soul", "source_book", "fv5", "confirm_exclude"}},
			"text":       map[string]any{"type": "string"},
			"query":      map[string]any{"type": "string"},
			"space":      map[string]any{"type": "string"},
			"branch":     map[string]any{"type": "string"},
			"strict":     map[string]any{"type": "boolean"},
			"limit":      map[string]any{"type": "integer"},
			"autoAnchor": map[string]any{"type": "boolean"},
			"vector":     map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "number"}},
		},
	}
}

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
	"github.com/kryptokrates/nektar-memory/internal/fraglaw"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/ilang"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/kryptokrates/nektar-memory/internal/service"
	"github.com/kryptokrates/nektar-memory/internal/uisurface"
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

func registerHandoffMCPTool(srv *mcp.Server, app *service.App, clientID string) {
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "handoff",
		Title:       "PR Proofs & Session Handoff",
		Description: "Create PR proofs, session packets, Rule promotions, MemoryPacket transfers, Clearance KeyRings, and 1bsv Market actions. Actions: `pr_proof`, `share`, `adopt`, `boot_packet`, `paste_packet`, `handoff_review`, `promote_to_judge`, `issue_keyring`, `list_keyrings`, `revoke_keyring`, `simulate_view`, `rotate_epoch`, `market_policy` (productKind=show|evaluate|export), `market_discover` (query?, space?), `market_publish` (space, seq?, priceSats?, productKind?, dryRun?), `market_retract` (offerId), `market_buy` (offerId, targetSpace?), `market_bounty` (productKind=post|fulfill, query?, offerId?, priceSats?, space?, seq?), `market_reclaim` (offerId), `market_history` (space?, limit?).",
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
			PriceSats:         args.PriceSats,
			DeliverBbox:       args.Deliver,
			BboxHubURL:        strings.TrimSpace(args.HubURL),
		})
	case "adopt":
		return app.AdoptMemoryPacket(ctx, service.AdoptRequest{
			Source:  args.CardSource,
			Space:   sp,
			Branch:  args.Branch,
			Offline: args.Offline,
			Inbox:   args.Inbox || strings.EqualFold(strings.TrimSpace(args.CardSource), "inbox"),
			HubURL:  strings.TrimSpace(args.HubURL),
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
	case "market_policy", "market_discover", "market_publish", "market_retract", "market_buy", "market_bounty", "market_reclaim", "market_history":
		return execHandoffMarketAction(ctx, app, clientID, act, sp, args)
	default:
		return nil, fmt.Errorf("unsupported handoff action %q", args.Action)
	}
}

func execHandoffMarketAction(ctx context.Context, app *service.App, clientID, act, sp string, args brainActionArgs) (any, error) {
	if app == nil || app.Judge == nil {
		return nil, errors.New("local Nektar engine (`nektar up`) is required for 1bsv Market operations")
	}
	if strings.EqualFold(strings.TrimSpace(args.Zone), "vault") {
		return nil, errors.New("vault_agent_forbidden: autonomous AI agents can never publish or unlock Vault items")
	}
	sub := strings.TrimPrefix(act, "market_")
	pOp := strings.ToLower(strings.TrimSpace(args.ProductKind))
	if sub == "policy" {
		if pOp == "" {
			pOp = "show"
		}
		if pOp == "preset" || pOp == "set" || pOp == "import" {
			return nil, errors.New("policy_admin_forbidden: autonomous AI agents cannot modify or import Market Policy (BRC-179 tier=policy_admin)")
		}
	} else if pOp == "" {
		pOp = "post"
	}
	var doms []string
	if strings.TrimSpace(args.Domain) != "" {
		doms = []string{strings.TrimSpace(args.Domain)}
	}
	body := map[string]any{
		"space":       sp,
		"seq":         args.Seq,
		"title":       firstNonEmptyMCP(args.Text, args.Message),
		"domains":     doms,
		"priceSats":   args.PriceSats,
		"sats":        args.PriceSats,
		"productKind": args.ProductKind,
		"op":          pOp,
		"action":      firstNonEmptyMCP(args.Query, "buy"),
		"minEpoch":    args.MinEpoch,
		"maxEpoch":    args.MaxEpoch,
		"offerId":     args.OfferID,
		"wantId":      args.OfferID,
		"id":          args.OfferID,
		"query":       args.Query,
		"targetSpace": args.TargetSpace,
		"limit":       args.Limit,
		"dryRun":      args.DryRun,
	}
	return app.Judge.CallMarket(ctx, firstNonEmptyMCP(clientID, "mcp"), sub, body)
}

func resolvePlainZoneToLevel(rawZone string, legacyPublic, legacyLocked bool) (level int, isPublic bool, err error) {
	if strings.TrimSpace(rawZone) == "" {
		if legacyLocked {
			return memengine.LockedNoteLevel, false, nil
		}
		if legacyPublic {
			return 0, true, nil
		}
		return memengine.DefaultPrivateNoteLevel, false, nil
	}
	return fraglaw.ParseAccessZone(rawZone)
}

func resolveHandoffZonePublicOnly(rawZone string, legacyPublicOnly bool) (bool, error) {
	z := strings.ToLower(strings.TrimSpace(rawZone))
	switch z {
	case "":
		return legacyPublicOnly, nil
	case "public":
		return true, nil
	case "context", "working_memory", "working-memory", "working", "private":
		return false, nil
	case "vault", "locked_vault", "locked-vault", "locked", "secrets", "secret":
		return false, errors.New("vault secrets can never be exported in Clearance KeyRings or MemoryPacket Delegated Graph Instances (hint: use zone=\"public\" or zone=\"context\")")
	default:
		return false, fmt.Errorf("invalid zone %q (hint: use \"public\" or \"context\")", rawZone)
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

func registerOptionalILangMCPTool(srv *mcp.Server, app *service.App, _ string) {
	type ilangArgs struct {
		Action     string             `json:"action"`
		Text       string             `json:"text,omitempty"`
		Query      string             `json:"query,omitempty"`
		Strict     bool               `json:"strict,omitempty"`
		Limit      int                `json:"limit,omitempty"`
		Space      string             `json:"space,omitempty"`
		Branch     string             `json:"branch,omitempty"`
		AutoAnchor bool               `json:"autoAnchor,omitempty"`
		Vector     map[string]float64 `json:"vector,omitempty"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "ilang",
		Title:       "iLang Offline Tools",
		Description: "Offline iLang v5.0 validator, lookup, and deterministic f_v5 evaluator.",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: new(false),
			IdempotentHint:  true,
			OpenWorldHint:   new(false),
		},
		InputSchema: uisurface.CompactILangToolSchema(),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args ilangArgs) (*mcp.CallToolResult, any, error) {
		act := strings.ToLower(strings.TrimSpace(args.Action))
		var (
			out any
			err error
		)
		switch act {
		case "manifest":
			out, err = ilang.VerifyCanonIntegrity()
		case "runtime":
			out, err = ilang.Runtime()
		case "full":
			out, err = ilang.FullSection(args.Query)
		case "validate":
			out, err = ilang.Validate(args.Text, args.Strict)
		case "lookup":
			hits, lErr := ilang.LookupTerm(args.Query, args.Limit)
			out, err = map[string]any{"count": len(hits), "entries": hits}, lErr
		case "soul":
			out, err = ilang.Soul()
		case "source_book":
			out, err = ilang.SourceBook()
		case "fv5":
			out = ilang.EvalFV5Traced(args.Vector)
		case "confirm_exclude":
			out, err = app.ConfirmBrainExclude(ctx, args.Space, args.Branch, "", "", args.Query, args.AutoAnchor)
		default:
			return nil, nil, fmt.Errorf("ilang: unsupported action %q", args.Action)
		}
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(out)
	})
}

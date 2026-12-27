package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kryptokrates/nektar-core/memengine"

	"github.com/kryptokrates/nektar-memory/internal/fraglaw"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/ilang"
	"github.com/kryptokrates/nektar-memory/internal/service"
	"github.com/kryptokrates/nektar-memory/internal/uisurface"
)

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

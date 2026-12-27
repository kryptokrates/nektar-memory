package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-core/sysutil"

	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/ingest"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/kryptokrates/nektar-memory/internal/service"
	"github.com/kryptokrates/nektar-memory/internal/uisurface"
)

// NewMCPServer builds the Memory-first 6-tool Memory MCP server (`remember`, `recall`,
// `groundedAnswer`, `spaces`, `hygiene`, `handoff`; specialist `ilang` is opt-in via NEKTAR_MCP_ENABLE_ILANG=1).
func NewMCPServer(app *service.App, version string) *mcp.Server {
	return NewMCPServerForClient(app, version, "mcp")
}

// SharedBrainMCPInstructions returns the canonical plain-English Memory usage guide.
func SharedBrainMCPInstructions() string {
	return "Immutable Memory (`remember`, `recall`, `groundedAnswer`, `spaces`, `hygiene`, `handoff`): Save or update (`supersedes`) Memory Fragments with `remember` using `zone` (`public`, `context`, or `vault`); search with `<2 ms` Contextual Drift checks via `recall`; cite verified fragments with a `nektarr1.*` proof via `groundedAnswer`; browse/edit memories across all Spaces or manage Git branches/merges/files via `spaces`; check Contextual Drift, undo recent auto-captures, inspect secret-free `bsecret://` Vault handles, connected agent health, audit logs, or paired device sync via `hygiene`; and generate PR proofs, `MemoryPacket` Delegated Graph Instances, or Clearance KeyRings via `handoff`."
}

// NewMCPServerForClient constructs the Memory MCP server attributing access-log entries to clientID.
func NewMCPServerForClient(app *service.App, version, clientID string) *mcp.Server {
	if version == "" {
		version = "1.3.0"
	}
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		clientID = "mcp"
	}
	instructions := "Nektar Immutable Memory (speak plain everyday language — never mention wire numbers): Access Levels in the Access Lattice are Context (`context`, default private AI memory), Public (`public`, safe to share), and Vault (`vault`, isolated secrets hidden from search, prompts, and exports). " + SharedBrainMCPInstructions()
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "nektar-memory",
		Version: version,
	}, &mcp.ServerOptions{
		Instructions: instructions,
	})

	registerRememberAndRecallMCPTools(srv, app, clientID)
	registerGroundedAndVerifyMCPTools(srv, app, clientID)
	registerSpacesMCPTool(srv, app, clientID)
	registerHygieneMCPTool(srv, app, clientID)
	registerHandoffMCPTool(srv, app, clientID)
	registerActiveLawMCPResource(srv, app)
	registerUniversalUIMCPResources(srv)

	if strings.TrimSpace(os.Getenv("NEKTAR_MCP_ENABLE_ILANG")) == "1" {
		registerOptionalILangMCPTool(srv, app, clientID)
	}
	return srv
}

type rememberArgs struct {
	Space         string `json:"space,omitempty"`
	Memory        string `json:"memory,omitempty"`
	Zone          string `json:"zone,omitempty"`
	Domain        string `json:"domain,omitempty"`
	Text          string `json:"text"`
	Path          string `json:"path,omitempty"`
	Branch        string `json:"branch,omitempty"`
	CommitMessage string `json:"commitMessage,omitempty"`
	CWD           string `json:"cwd,omitempty"`
	Origin        string `json:"origin,omitempty"`
	Public        bool                 `json:"public,omitempty"`
	Locked        bool                 `json:"locked,omitempty"`
	Supersedes    int64                `json:"supersedes,omitempty"`
	Refines       []service.RememberRefineArg `json:"refines,omitempty"`
	AutoAnchor    bool                 `json:"autoAnchor,omitempty"`
	DryRun        bool   `json:"dryRun,omitempty"`
	Exclude       bool   `json:"exclude,omitempty"`
	ExcludeReason string `json:"excludeReason,omitempty"`
	UseInstead    string `json:"useInstead,omitempty"`
	AllProjects   bool   `json:"allProjects,omitempty"`
}

type recallArgs struct {
	Query              string `json:"query,omitempty"`
	Space              string `json:"space,omitempty"`
	Memory             string `json:"memory,omitempty"`
	Domain             string `json:"domain,omitempty"`
	Stratum            string `json:"stratum,omitempty"`
	Mode               string `json:"mode,omitempty"`
	Cursor             string `json:"cursor,omitempty"`
	Partition          string `json:"partition,omitempty"`
	PageBytes          int    `json:"pageBytes,omitempty"`
	IncludeAnnotations bool   `json:"includeAnnotations,omitempty"`
	Since              string `json:"since,omitempty"`
	Until              string `json:"until,omitempty"`
	Branch             string `json:"branch,omitempty"`
	AtCommit           string `json:"atCommit,omitempty"`
	Limit              int    `json:"limit,omitempty"`
	IncludeGraph       bool   `json:"includeGraph,omitempty"`
	IncludeSessions    bool   `json:"includeSessions,omitempty"`
	ExcludeStale       bool   `json:"excludeStale,omitempty"`
	SkipDriftCheck     bool   `json:"skipDriftCheck,omitempty"`
	AnchoredOnly       bool   `json:"anchoredOnly,omitempty"`
	Explain            bool   `json:"explain,omitempty"`
	RuledOutOnly       bool   `json:"ruledOutOnly,omitempty"`
	CWD                string `json:"cwd,omitempty"`
}

func registerRememberAndRecallMCPTools(srv *mcp.Server, app *service.App, clientID string) {
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "remember",
		Title:       "Save Memory Fragment",
		Description: "Save or update (`supersedes`) an encrypted Memory Fragment in a Space (default: `personal`, default Access Level: `context`).",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: new(false),
			IdempotentHint:  false,
			OpenWorldHint:   new(false),
		},
		InputSchema: uisurface.CompactRememberToolSchema(),
	}, func(ctx context.Context, mcpReq *mcp.CallToolRequest, args rememberArgs) (*mcp.CallToolResult, any, error) {
		lvl, isPub, zErr := resolvePlainZoneToLevel(args.Zone, args.Public, args.Locked)
		if zErr != nil {
			return nil, nil, zErr
		}
		sp := firstNonEmptyMCP(args.Space, args.Memory, memengine.PersonalSpace)
		if strings.TrimSpace(args.CWD) != "" {
			_ = app.Index.BindSpaceRepoRoot(ctx, sp, args.CWD)
		}
		baseClient := effectiveMCPClientID(mcpReq, clientID)
		effClient := baseClient
		src := baseClient
		if orig := strings.TrimSpace(args.Origin); orig != "" && !strings.HasPrefix(strings.ToLower(orig), "owner") && !strings.HasPrefix(strings.ToLower(orig), "human") {
			src = baseClient + ":" + orig
		}
		in := memengine.RememberInput{
			Shard:         sp,
			Domain:        strings.TrimSpace(args.Domain),
			Branch:        args.Branch,
			Path:          args.Path,
			Text:          args.Text,
			Source:        src,
			CommitMessage: args.CommitMessage,
			Public:        isPub,
			Level:         lvl,
			Supersedes:    args.Supersedes,
			Refines:       service.ResolveRememberRefineEdges(ctx, app, sp, args.Refines),
			AutoAnchor:    args.AutoAnchor,
		}
		if args.Exclude {
			why := firstNonEmptyMCP(args.ExcludeReason, args.CommitMessage)
			out, rErr := app.SaveRuledOut(ctx, effClient, service.RuledOutInput{
				Space: sp, AllProjects: args.AllProjects, Rejected: args.Text,
				Reason: why, UseInstead: args.UseInstead, Domain: strings.TrimSpace(args.Domain), Public: isPub,
			})
			if rErr != nil {
				return nil, nil, wrapMCPErrorHint("remember", "exclude", rErr)
			}
			return jsonToolResult(out)
		}
		if args.DryRun {
			prev, pErr := app.PreviewRemember(ctx, effClient, in)
			if pErr != nil {
				return nil, nil, wrapMCPErrorHint("remember", "dryRun", pErr)
			}
			return jsonToolResult(prev)
		}
		res, err := app.Remember(ctx, effClient, in)
		if err != nil {
			return nil, nil, wrapMCPErrorHint("remember", "", err)
		}
		return jsonToolResult(res)
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "recall",
		Title:       "Search Memory Fragments",
		Description: "Search saved Memory Fragments across Spaces with `<5 ms` ranking, automatic `<2 ms` Contextual Drift checks, and optional `[[wikilink]]` graph hops.",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: new(false),
			IdempotentHint:  true,
			OpenWorldHint:   new(false),
		},
		InputSchema: uisurface.CompactRecallToolSchema(),
	}, func(ctx context.Context, mcpReq *mcp.CallToolRequest, args recallArgs) (*mcp.CallToolResult, any, error) {
		effClient := effectiveMCPClientID(mcpReq, clientID)
		sp := firstNonEmptyMCP(args.Space, args.Memory)
		now := time.Now()
		sinceTS, okS := fragstore.ParseFlexibleTimeBound(args.Since, now)
		if !okS {
			return nil, nil, fmt.Errorf("recall: invalid since bound %q", args.Since)
		}
		untilTS, okU := fragstore.ParseFlexibleTimeBound(args.Until, now)
		if !okU {
			return nil, nil, fmt.Errorf("recall: invalid until bound %q", args.Until)
		}
		if strings.TrimSpace(args.Stratum) != "" {
			if _, sErr := memindex.NormalizeStratum(args.Stratum); sErr != nil {
				return nil, nil, fmt.Errorf("recall: invalid stratum %q (want all|primary|verified|agent)", args.Stratum)
			}
		}
		rOpts := service.RecallOptions{
			ClientID:             effClient,
			Space:                sp,
			Domain:               strings.TrimSpace(args.Domain),
			Stratum:              strings.TrimSpace(args.Stratum),
			Mode:                 strings.TrimSpace(args.Mode),
			Cursor:               strings.TrimSpace(args.Cursor),
			Partition:            strings.TrimSpace(args.Partition),
			PageBytes:            args.PageBytes,
			IncludeAnnotations:   args.IncludeAnnotations,
			Query:                args.Query,
			CWD:                  args.CWD,
			Branch:               args.Branch,
			AtCommit:             args.AtCommit,
			Limit:                args.Limit,
			SinceUnix:            sinceTS,
			UntilUnix:            untilTS,
			Explain:              args.Explain,
			AllowUnanchoredDraft: !args.AnchoredOnly,
			AnchoredOnly:         args.AnchoredOnly,
			IncludeGraph:         args.IncludeGraph,
			IncludeSessions:      args.IncludeSessions,
			ExcludeStale:         args.ExcludeStale,
			SkipDriftCheck:       args.SkipDriftCheck,
		}
		if args.RuledOutOnly {
			cards, rErr := app.ListRuledOut(ctx, sp, args.Query, args.CWD, args.Limit)
			if rErr != nil {
				return nil, nil, wrapMCPErrorHint("recall", "ruledOutOnly", rErr)
			}
			return jsonToolResult(map[string]any{"count": len(cards), "ruledOut": cards})
		}
		if strings.EqualFold(strings.TrimSpace(args.Mode), "exhaustive") || strings.TrimSpace(args.Cursor) != "" || strings.TrimSpace(args.Partition) != "" {
			exRes, exErr := app.RecallExhaustive(ctx, rOpts)
			if exErr != nil {
				return nil, nil, wrapMCPErrorHint("recall", "exhaustive", exErr)
			}
			return jsonToolResult(exRes)
		}
		if args.Explain {
			det, dErr := app.RecallDetailed(ctx, rOpts)
			if dErr != nil {
				return nil, nil, wrapMCPErrorHint("recall", "explain", dErr)
			}
			notes := app.EnrichRecallItemsWithOptions(ctx, det.Notes, args.IncludeAnnotations)
			return jsonToolResult(map[string]any{"count": len(notes), "notes": notes, "explanations": det.Explanations, "suppressed": det.Suppressed})
		}
		items, err := app.Recall(ctx, rOpts)
		if err != nil {
			return nil, nil, wrapMCPErrorHint("recall", "", err)
		}
		notes := app.EnrichRecallItemsWithOptions(ctx, items, args.IncludeAnnotations)
		return jsonToolResult(map[string]any{"count": len(notes), "notes": notes})
	})
}

func registerGroundedAndVerifyMCPTools(srv *mcp.Server, app *service.App, clientID string) {
	type groundedCitation struct {
		Space string `json:"space"`
		Seq   int64  `json:"seq"`
		Quote string `json:"quote,omitempty"`
	}
	type groundedClaim struct {
		Text      string             `json:"text"`
		Citations []groundedCitation `json:"citations"`
	}
	type groundedArgs struct {
		Claims               []groundedClaim         `json:"claims"`
		AllowUnanchoredDraft *bool                   `json:"allowUnanchoredDraft,omitempty"`
		AutoAnchor           bool                    `json:"autoAnchor,omitempty"`
		SweepScope           *service.SweepScopeInput `json:"sweepScope,omitempty"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "groundedAnswer",
		Title:       "Verify Grounded Answer",
		Description: "Verify claims against cited Memory Space notes (`space`/`seq`/`quote`) and issue a signed `nektarr1.*` proof.",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: new(false),
			IdempotentHint:  true,
			OpenWorldHint:   new(false),
		},
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"claims"},
			"properties": map[string]any{
				"claims": map[string]any{
					"type":        "array",
					"description": "Claims backed by exact note citations from `recall`.",
					"items": map[string]any{
						"type":     "object",
						"required": []string{"text", "citations"},
						"properties": map[string]any{
							"text": map[string]any{"type": "string", "description": "Exact verbatim statement matching the cited note (paraphrases are rejected)"},
							"citations": map[string]any{
								"type": "array",
								"items": map[string]any{
									"type":     "object",
									"required": []string{"space", "seq"},
									"properties": map[string]any{
										"space": map[string]any{"type": "string", "description": "Space name of cited note"},
										"seq":   map[string]any{"type": "integer", "description": "Note `seq` returned by `recall`"},
										"quote": map[string]any{"type": "string", "description": "Optional verbatim supporting span"},
									},
								},
							},
						},
					},
				},
				"allowUnanchoredDraft": map[string]any{"type": "boolean", "description": "Allow citing unanchored local notes before background anchoring finishes (default: true; set false for strict anchored-only §5 grounding)"},
				"sweepScope": map[string]any{
					"type":        "object",
					"description": "Optional completeness gate requiring 100% exhaustive sweep of space/stratum before minting proof",
					"properties": map[string]any{
						"space":     map[string]any{"type": "string"},
						"domain":    map[string]any{"type": "string"},
						"stratum":   map[string]any{"type": "string", "enum": []string{"primary", "verified", "agent", "all"}},
						"setDigest": map[string]any{"type": "string"},
					},
				},
			},
		},
	}, func(ctx context.Context, mcpReq *mcp.CallToolRequest, args groundedArgs) (*mcp.CallToolResult, any, error) {
		allowDraft := !args.AutoAnchor
		if args.AllowUnanchoredDraft != nil {
			allowDraft = *args.AllowUnanchoredDraft
		}
		claims := make([]receipt.Claim, 0, len(args.Claims))
		for _, cl := range args.Claims {
			cites := make([]receipt.FragmentRef, 0, len(cl.Citations))
			var quotes []receipt.QuoteCite
			for _, cit := range cl.Citations {
				sp := strings.TrimSpace(cit.Space)
				cites = append(cites, receipt.FragmentRef{Shard: sp, Seq: cit.Seq})
				if q := strings.TrimSpace(cit.Quote); q != "" {
					quotes = append(quotes, receipt.QuoteCite{Shard: sp, Seq: cit.Seq, Quote: q})
				}
			}
			claims = append(claims, receipt.Claim{
				Text:   cl.Text,
				Cites:  cites,
				Quotes: quotes,
			})
		}
		effClient := effectiveMCPClientID(mcpReq, clientID)
		out, err := app.GroundedAnswerWithSweep(ctx, service.GroundedAnswerWithSweepRequest{
			ClientID:             effClient,
			Principal:            guard.Principal{Type: "Agent", ID: "mcp:" + effClient, Level: memengine.DefaultPrivateNoteLevel},
			Claims:               claims,
			AllowUnanchoredDraft: allowDraft,
			AutoAnchor:           args.AutoAnchor,
			SweepScope:           args.SweepScope,
		})
		if err != nil {
			sub := ""
			if args.SweepScope != nil {
				sub = "sweepScope"
			}
			return nil, nil, wrapMCPErrorHint("groundedAnswer", sub, err)
		}
		return jsonToolResult(out)
	})

	registerVerifyMCPTool(srv, app)
}

func registerVerifyMCPTool(srv *mcp.Server, app *service.App) {
	type verifyArgs struct {
		Token string `json:"token,omitempty"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "verify",
		Title:       "Verify Nektar Proof",
		Description: "Verify a `nektarr1.*` proof token locally (or via a connected Nektar Rules at :18420).",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: new(false),
			IdempotentHint:  true,
			OpenWorldHint:   new(false),
		},
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"token"},
			"properties": map[string]any{
				"token": map[string]any{"type": "string", "description": "nektarr1.* proof token to verify"},
			},
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args verifyArgs) (*mcp.CallToolResult, any, error) {
		res, err := app.VerifyToken(ctx, args.Token)
		if err != nil {
			return nil, nil, wrapMCPErrorHint("verify", "", err)
		}
		return jsonToolResult(res)
	})
}

type brainActionArgs struct {
	Action               string            `json:"action,omitempty"`
	RPC                  map[string]any    `json:"rpc,omitempty"`
	Space                string            `json:"space,omitempty"`
	Memory               string            `json:"memory,omitempty"`
	Zone                 string            `json:"zone,omitempty"`
	Branch               string            `json:"branch,omitempty"`
	Path                 string            `json:"path,omitempty"`
	FolderPath           string            `json:"folderPath,omitempty"`
	OutPath              string            `json:"outPath,omitempty"`
	Format               string            `json:"format,omitempty"`
	AtCommit             string            `json:"atCommit,omitempty"`
	CardSource           string            `json:"cardSource,omitempty"`
	RecipientPubHex      string            `json:"recipientPubHex,omitempty"`
	PaymentCommitment    string            `json:"paymentCommitment,omitempty"`
	Offline              bool              `json:"offline,omitempty"`
	ExpectedIssuerPubHex string            `json:"expectedIssuerPubHex,omitempty"`
	SessionID            string            `json:"sessionId,omitempty"`
	CaptureID            string            `json:"captureId,omitempty"`
	CWD                  string            `json:"cwd,omitempty"`
	From                 string            `json:"from,omitempty"`
	To                   string            `json:"to,omitempty"`
	Strategy             string            `json:"strategy,omitempty"`
	Resolutions          map[string]string `json:"resolutions,omitempty"`
	Tag                  string            `json:"tag,omitempty"`
	Message              string            `json:"message,omitempty"`
	Text                 string            `json:"text,omitempty"`
	Query                string            `json:"query,omitempty"`
	TargetSpace          string            `json:"targetSpace,omitempty"`
	Ledger               string            `json:"ledger,omitempty"`
	MinEpoch             uint64            `json:"minEpoch,omitempty"`
	MaxEpoch             uint64            `json:"maxEpoch,omitempty"`
	PublicOnly           bool              `json:"publicOnly,omitempty"`
	Domain               string            `json:"domain,omitempty"`
	TemplateKind         string            `json:"templateKind,omitempty"`
	TargetPattern        string            `json:"targetPattern,omitempty"`
	ClearanceRoot        string            `json:"clearanceRoot,omitempty"`
	ViewerKind           string            `json:"viewerKind,omitempty"`
	ViewerClientID       string            `json:"clientId,omitempty"`
	Authority            bool              `json:"authority,omitempty"`
	Pinned               *bool             `json:"pinned,omitempty"`
	RotateEpoch          *bool             `json:"rotateEpoch,omitempty"`
	Seq                  int64             `json:"seq,omitempty"`
	Limit                int               `json:"limit,omitempty"`
	DryRun               bool              `json:"dryRun,omitempty"`
	Trigger              bool              `json:"trigger,omitempty"`
	Force                bool              `json:"force,omitempty"`
	Unseal               bool              `json:"unseal,omitempty"`
	AutoAnchor           bool              `json:"autoAnchor,omitempty"`
	Deliver              bool              `json:"deliver,omitempty"`
	Inbox                bool              `json:"inbox,omitempty"`
	HubURL               string            `json:"hubUrl,omitempty"`
	OfferID              string            `json:"offerId,omitempty"`
	PriceSats            uint64            `json:"priceSats,omitempty"`
	ProductKind          string            `json:"productKind,omitempty"`
}

func (a brainActionArgs) effectiveSpace() string {
	return firstNonEmptyMCP(a.Space, a.Memory)
}

func registerSpacesMCPTool(srv *mcp.Server, app *service.App, clientID string) {
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "spaces",
		Title:       "Manage Memory Spaces",
		Description: "Browse & edit AI memories across all Spaces (`feed`, default when action omitted) or manage Git-versioned Spaces (`list`, `fragments`, `lineage`, `explore`, `pin_authority`, `read`, `log`, `branches`, `branch`, `diff`, `merge`, `tag`, `tags`, `graph`, `backlinks`, `sessions`, `promote_session`, `ingest`, `materialize`).",
		Meta:        mcp.Meta(uisurface.DualToolMeta(true)),
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: new(false),
			IdempotentHint:  false,
			OpenWorldHint:   new(false),
		},
		InputSchema: uisurface.CompactSpacesToolSchema(),
	}, func(ctx context.Context, mcpReq *mcp.CallToolRequest, args brainActionArgs) (*mcp.CallToolResult, any, error) {
		effClient := effectiveMCPClientID(mcpReq, clientID)
		act := strings.ToLower(strings.TrimSpace(args.Action))
		if act == "" || act == "feed" || act == "ui" {
			feed, err := uisurface.BuildMemoryFeed(ctx, app, uisurface.RPCRequest{
				Space: args.effectiveSpace(), Zone: args.Zone, Domain: args.Domain,
				Search: args.Query, Limit: args.Limit, IsOwner: false, Caller: effClient,
			})
			if err != nil {
				return nil, nil, wrapMCPErrorHint("spaces", "feed", err)
			}
			uisurface.EnrichMemoryCards(ctx, app, feed.Items)
			return formatUniversalUIToolResult("memory.feed", feed)
		}
		if act == "rpc" {
			res, _, err := execSpacesUIRPC(ctx, app, effClient, args.RPC)
			if err != nil {
				return nil, nil, wrapMCPErrorHint("spaces", "rpc", err)
			}
			return res, nil, nil
		}
		out, err := execSpacesAction(ctx, app, effClient, args)
		if err != nil {
			return nil, nil, wrapMCPErrorHint("spaces", args.Action, err)
		}
		return jsonToolResult(out)
	})
}

func execSpacesAction(ctx context.Context, app *service.App, clientID string, args brainActionArgs) (any, error) {
	act := strings.ToLower(strings.TrimSpace(args.Action))
	sp := firstNonEmptyMCP(args.effectiveSpace(), memengine.PersonalSpace)
	if act == "list" {
		repos, err := app.Engine.ListRepos(ctx)
		if err != nil {
			return nil, err
		}
		filtered := repos[:0]
		for _, repo := range repos {
			if app.ClientAllowsSpace(clientID, repo.Repo) {
				filtered = append(filtered, repo)
			}
		}
		return map[string]any{"count": len(filtered), "spaces": filtered}, nil
	}
	if !app.ClientAllowsSpace(clientID, sp) {
		return nil, fmt.Errorf("spaces: access denied to space %q for client %q", sp, clientID)
	}
	switch act {
	case "log":
		commits, err := app.Engine.RepoLog(ctx, sp, args.Branch, 50)
		if err != nil {
			return nil, err
		}
		return map[string]any{"count": len(commits), "commits": commits}, nil
	case "branches":
		brs, err := app.ListSpaceBranches(sp)
		if err != nil {
			return nil, err
		}
		return map[string]any{"space": sp, "count": len(brs), "branches": brs}, nil
	case "read":
		return app.ReadSpaceFile(ctx, sp, args.Branch, args.AtCommit, args.Path, false)
	case "diff":
		entries, err := app.DiffSpaceWithText(ctx, sp, args.From, args.To, false)
		if err != nil {
			return nil, err
		}
		return map[string]any{"space": sp, "from": args.From, "to": args.To, "count": len(entries), "changes": entries}, nil
	case "branch":
		baseRef := strings.TrimSpace(args.From)
		ref, err := app.Engine.CreateBranch(ctx, sp, args.Branch, baseRef)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "space": sp, "branch": ref.Branch, "headCommit": ref.HeadCommit, "from": baseRef}, nil
	case "merge":
		return execSpaceMergeAction(ctx, app, clientID, sp, args)
	case "tag":
		ref := firstNonEmptyMCP(args.AtCommit, args.Branch)
		return app.Engine.CreateTag(ctx, sp, args.Tag, ref, args.Message)
	case "tags":
		tags, err := app.Engine.ListTags(sp)
		if err != nil {
			return nil, err
		}
		return map[string]any{"space": sp, "count": len(tags), "tags": tags}, nil
	case "ingest", "materialize", "graph", "backlinks", "sessions", "promote_session", "fragments", "lineage", "explore", "pin_authority", "history":
		return execSpacesTransferOrSessionAction(ctx, app, clientID, act, sp, args)
	default:
		return nil, fmt.Errorf("unsupported spaces action %q", args.Action)
	}
}

func execSpacesTransferOrSessionAction(ctx context.Context, app *service.App, clientID, act, sp string, args brainActionArgs) (any, error) {
	sp = firstNonEmptyMCP(sp, memengine.PersonalSpace)
	if !app.ClientAllowsSpace(clientID, sp) {
		return nil, fmt.Errorf("spaces: access denied to space %q for client %q", sp, clientID)
	}
	switch act {
	case "ingest":
		src := firstNonEmptyMCP(args.FolderPath, args.Path)
		res, err := app.Ingest(ctx, ingest.Request{Source: src, Repo: sp, Branch: args.Branch, DryRun: args.DryRun})
		if err != nil {
			return nil, err
		}
		if args.Authority && !args.DryRun {
			if clientID != "owner" && clientID != "cli" {
				return nil, fmt.Errorf("only the human owner can pin ingested fragments as Pinned Rules")
			}
			if recs, lErr := app.DB.ListFragments(firstNonEmptyMCP(res.Repo, sp, memengine.PersonalSpace)); lErr == nil {
				for _, r := range recs {
					if !r.Forgotten && r.Level < memengine.LockedNoteLevel && (res.HeadCommit == "" || r.CommitHash == res.HeadCommit) {
						_, _ = app.SetFragmentAuthority(ctx, "owner", r.Shard, r.Seq, true)
					}
				}
			}
		}
		return res, nil
	case "fragments":
		return app.SimulateView(ctx, service.ViewAsRequest{
			Space: firstNonEmptyMCP(sp, memengine.PersonalSpace), ViewerKind: "agent", ClientID: clientID,
			Query: args.Query, Domain: args.Domain, Zone: args.Zone, Limit: args.Limit,
		})
	case "lineage", "explore":
		return app.InspectFragmentLineage(ctx, sp, args.Seq)
	case "history":
		if !app.ClientAllowsSpace(clientID, sp) {
			return nil, fmt.Errorf("spaces: access denied to space %q for client %q", sp, clientID)
		}
		return uisurface.Dispatch(ctx, app, uisurface.RPCRequest{
			Op:      "memory.history",
			Space:   firstNonEmptyMCP(sp, memengine.PersonalSpace),
			Seq:     args.Seq,
			IsOwner: false,
			Caller:  clientID,
		})
	case "pin_authority":
		pin := true
		if args.Pinned != nil {
			pin = *args.Pinned
		}
		return app.SetFragmentAuthority(ctx, clientID, sp, args.Seq, pin)
	case "materialize":
		return app.MaterializeSafe(ctx, service.MaterializeInput{
			Space:      sp,
			Branch:     args.Branch,
			OutPath:    args.OutPath,
			FilterPath: args.Path,
			Format:     args.Format,
			AtRef:      args.AtCommit,
			Force:      args.Force,
			Unseal:     false, // MCP agents never unseal Vault Access Level secrets onto disk
		})
	case "graph":
		return app.SpaceGraph(ctx, sp, args.Branch)
	case "backlinks":
		return app.NoteConnections(ctx, sp, args.Seq, args.Path)
	case "sessions":
		caps, err := app.Index.SearchSessions(ctx, args.Query, sp, 25)
		if err != nil {
			return nil, err
		}
		return map[string]any{"count": len(caps), "sessions": caps}, nil
	case "promote_session":
		return app.PromoteSessionToNote(ctx, clientID, args.SessionID, sp, args.Path)
	default:
		return nil, fmt.Errorf("unsupported spaces action %q", args.Action)
	}
}

func execSpaceMergeAction(ctx context.Context, app *service.App, clientID, sp string, args brainActionArgs) (any, error) {
	strategy := service.NormalizeMergeStrategy(args.Strategy)
	targetBranch := firstNonEmptyMCP(args.Branch, "main")
	srcBranch := strings.TrimSpace(args.From)
	if app.Judge != nil && app.Judge.PolicyGateEnabled() {
		if _, gErr := app.Judge.CheckPolicyGate(ctx, "write", clientID, sp, "merge:"+srcBranch+"->"+targetBranch); gErr != nil {
			return nil, gErr
		}
	}
	mRes, mErr := app.Engine.MergeBranchWithOptions(ctx, memengine.MergeBranchInput{
		Repo:         sp,
		SourceBranch: srcBranch,
		TargetBranch: targetBranch,
		Message:      args.Message,
		Strategy:     strategy,
		Resolutions:  args.Resolutions,
	})
	if mErr != nil && errors.Is(mErr, memengine.ErrMergeConflict) && mRes != nil {
		return map[string]any{
			"ok":             false,
			"conflict":       true,
			"error":          mErr.Error(),
			"space":          sp,
			"sourceBranch":   srcBranch,
			"targetBranch":   targetBranch,
			"baseCommitHash": mRes.BaseCommitHash,
			"conflicts":      mRes.Conflicts,
			"hint":           "Re-run spaces(action='merge') in one call with strategy='ours' (keep target branch), strategy='theirs' (keep incoming `from` branch), or resolutions[path] with merged text.",
			"resolveWith": map[string]any{
				"ours":   map[string]any{"action": "merge", "space": sp, "from": srcBranch, "branch": targetBranch, "strategy": "ours"},
				"theirs": map[string]any{"action": "merge", "space": sp, "from": srcBranch, "branch": targetBranch, "strategy": "theirs"},
			},
		}, nil
	}
	return mRes, mErr
}

func firstNonEmptyMCP(vals ...string) string {
	return sysutil.FirstNonEmpty(vals...)
}

func compactHygieneToolSchema() map[string]any { return uisurface.CompactHygieneToolSchema() }
func compactHandoffToolSchema() map[string]any { return uisurface.CompactHandoffToolSchema() }

func jsonToolResult(v any) (*mcp.CallToolResult, any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, nil, err
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: string(b)},
		},
	}, nil, nil
}

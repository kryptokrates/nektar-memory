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

	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/ilang"
	"github.com/kryptokrates/nektar-memory/internal/ingest"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

// NewMCPServer builds the Memory-first 6-tool Memory MCP server (`remember`, `recall`,
// `groundedAnswer`, `spaces`, `hygiene`, `handoff`; specialist `ilang` is opt-in via NEKTAR_MCP_ENABLE_ILANG=1).
func NewMCPServer(app *service.App, version string) *mcp.Server {
	return NewMCPServerForClient(app, version, "mcp")
}

// SharedBrainMCPInstructions returns the canonical plain-English Memory usage guide.
func SharedBrainMCPInstructions() string {
	return "Memory (`remember`, `recall`, `groundedAnswer`, `spaces`, `hygiene`, `handoff`): Save or update (`supersedes`) notes with `remember` using `zone` (`public`, `working_memory`, or `locked_vault`); search with `<2 ms` live code-drift checks via `recall`; cite verified notes with a `nektarr1.*` receipt via `groundedAnswer`; manage Git branches/merges/files via `spaces`; check drift, undo recent auto-captures, inspect secret-free `bsecret://` Secret Door handles, connected agent health, audit logs, or paired device sync via `hygiene`; and generate PR proofs, Proof Cards, or session handoff packets via `handoff`."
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
	instructions := "Nektar Memory (speak plain everyday language — never mention wire numbers): Access Zones are Public (`public`), Working Memory (`working_memory`, default), and Locked Vault (`locked_vault`, hidden from search, chat bots, and exports). " + SharedBrainMCPInstructions()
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
	Refines       []rememberRefineArg  `json:"refines,omitempty"`
	AutoAnchor    bool                 `json:"autoAnchor,omitempty"`
	DryRun        bool   `json:"dryRun,omitempty"`
	Exclude       bool   `json:"exclude,omitempty"`
	ExcludeReason string `json:"excludeReason,omitempty"`
	UseInstead    string `json:"useInstead,omitempty"`
	AllProjects   bool   `json:"allProjects,omitempty"`
}

type recallArgs struct {
	Query           string `json:"query,omitempty"`
	Space           string `json:"space,omitempty"`
	Memory          string `json:"memory,omitempty"`
	Domain          string `json:"domain,omitempty"`
	Since           string `json:"since,omitempty"`
	Until           string `json:"until,omitempty"`
	Branch          string `json:"branch,omitempty"`
	AtCommit        string `json:"atCommit,omitempty"`
	Limit           int    `json:"limit,omitempty"`
	IncludeGraph    bool   `json:"includeGraph,omitempty"`
	IncludeSessions bool   `json:"includeSessions,omitempty"`
	ExcludeStale    bool   `json:"excludeStale,omitempty"`
	SkipDriftCheck  bool   `json:"skipDriftCheck,omitempty"`
	AnchoredOnly    bool   `json:"anchoredOnly,omitempty"`
	Explain         bool   `json:"explain,omitempty"`
	RuledOutOnly    bool   `json:"ruledOutOnly,omitempty"`
	CWD             string `json:"cwd,omitempty"`
}

func registerRememberAndRecallMCPTools(srv *mcp.Server, app *service.App, clientID string) {
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "remember",
		Title:       "Save Memory Note",
		Description: "Save or update (`supersedes`) an encrypted Markdown note in a Space (default: `personal`, default zone: `working_memory`).",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: new(false),
			IdempotentHint:  false,
			OpenWorldHint:   new(false),
		},
		InputSchema: compactRememberToolSchema(),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args rememberArgs) (*mcp.CallToolResult, any, error) {
		lvl, isPub, zErr := resolvePlainZoneToLevel(args.Zone, args.Public, args.Locked)
		if zErr != nil {
			return nil, nil, zErr
		}
		sp := firstNonEmptyMCP(args.Space, args.Memory, memengine.PersonalSpace)
		if strings.TrimSpace(args.CWD) != "" {
			_ = app.Index.BindSpaceRepoRoot(ctx, sp, args.CWD)
		}
		effClient := clientID
		var src string
		if orig := strings.TrimSpace(args.Origin); orig != "" {
			src = orig
			effClient = orig + ":" + clientID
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
			Refines:       resolveRememberRefineEdges(ctx, app, sp, args.Refines),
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
		Title:       "Search Memory Notes",
		Description: "Search saved Markdown notes across Spaces with `<5 ms` ranking, automatic `<2 ms` live code-drift checks, and optional `[[wikilink]]` graph hops.",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: new(false),
			IdempotentHint:  true,
			OpenWorldHint:   new(false),
		},
		InputSchema: compactRecallToolSchema(),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args recallArgs) (*mcp.CallToolResult, any, error) {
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
		rOpts := service.RecallOptions{
			ClientID:             clientID,
			Space:                sp,
			Domain:               strings.TrimSpace(args.Domain),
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
		if args.Explain {
			det, dErr := app.RecallDetailed(ctx, rOpts)
			if dErr != nil {
				return nil, nil, wrapMCPErrorHint("recall", "explain", dErr)
			}
			return jsonToolResult(map[string]any{"count": len(det.Notes), "notes": det.Notes, "explanations": det.Explanations, "suppressed": det.Suppressed})
		}
		items, err := app.Recall(ctx, rOpts)
		if err != nil {
			return nil, nil, wrapMCPErrorHint("recall", "", err)
		}
		return jsonToolResult(map[string]any{"count": len(items), "notes": items})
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
		Claims               []groundedClaim `json:"claims"`
		AllowUnanchoredDraft *bool           `json:"allowUnanchoredDraft,omitempty"`
		AutoAnchor           bool            `json:"autoAnchor,omitempty"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "groundedAnswer",
		Title:       "Verify Grounded Answer",
		Description: "Verify claims against cited Memory Space notes (`space`/`seq`/`quote`) and issue a signed `nektarr1.*` receipt.",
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
			},
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args groundedArgs) (*mcp.CallToolResult, any, error) {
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
		res, err := app.Engine.GroundedAnswer(ctx, memengine.GroundedAnswerInput{
			Claims:               claims,
			Principal:            guard.Principal{Type: "Agent", ID: "mcp:" + clientID, Level: memengine.DefaultPrivateNoteLevel},
			AllowUnanchoredDraft: allowDraft,
			AutoAnchor:           args.AutoAnchor,
		})
		if err != nil {
			return nil, nil, wrapMCPErrorHint("groundedAnswer", "", err)
		}
		return jsonToolResult(res)
	})

	type verifyArgs struct {
		Token string `json:"token,omitempty"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "verify",
		Title:       "Verify Nektar Receipt",
		Description: "Verify a `nektarr1.*` receipt token locally (or via a connected Nektar Rules at :18420).",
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
				"token": map[string]any{"type": "string", "description": "nektarr1.* receipt token to verify"},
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
	Action               string            `json:"action"`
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
	ZipBase64            string            `json:"zipBase64,omitempty"`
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
}

func (a brainActionArgs) effectiveSpace() string {
	return firstNonEmptyMCP(a.Space, a.Memory)
}

func registerSpacesMCPTool(srv *mcp.Server, app *service.App, clientID string) {
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "spaces",
		Title:       "Manage Memory Spaces",
		Description: "Manage Git-versioned Memory Spaces & immutable fragments. Actions: `list` (), `fragments` (space, zone?, domain?, q?), `lineage` / `explore` (space, seq), `pin_authority` (space, seq, pinned), `read` (space, path, branch?, atCommit?), `log` (space, branch?), `branches` (space), `branch` (space, branch, from?), `diff` (space, from, to), `merge` (space, from, branch?, strategy?=ours|theirs, resolutions?), `tag` (space, tag, branch?|atCommit?, message?), `tags` (space), `graph` (space, branch?), `backlinks` (space, seq?|path?), `sessions` (space?, query?), `promote_session` (sessionId, space, path?), `ingest` (folderPath, space, branch?), `materialize` (space, outPath, format?, branch?, force?).",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: new(false),
			IdempotentHint:  false,
			OpenWorldHint:   new(false),
		},
		InputSchema: compactSpacesToolSchema(),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args brainActionArgs) (*mcp.CallToolResult, any, error) {
		out, err := execSpacesAction(ctx, app, clientID, args)
		if err != nil {
			return nil, nil, wrapMCPErrorHint("spaces", args.Action, err)
		}
		return jsonToolResult(out)
	})
}

func execSpacesAction(ctx context.Context, app *service.App, clientID string, args brainActionArgs) (any, error) {
	act := strings.ToLower(strings.TrimSpace(args.Action))
	sp := args.effectiveSpace()
	switch act {
	case "list":
		repos, err := app.Engine.ListRepos(ctx)
		if err != nil {
			return nil, err
		}
		return map[string]any{"count": len(repos), "spaces": repos}, nil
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
	case "ingest", "materialize", "graph", "backlinks", "sessions", "promote_session", "fragments", "lineage", "pin_authority":
		return execSpacesTransferOrSessionAction(ctx, app, clientID, act, sp, args)
	default:
		return nil, fmt.Errorf("unsupported spaces action %q", args.Action)
	}
}

func execSpacesTransferOrSessionAction(ctx context.Context, app *service.App, clientID, act, sp string, args brainActionArgs) (any, error) {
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
			Unseal:     false, // MCP agents never unseal Locked Vault secrets onto disk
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
	strategy := normalizeMergeStrategy(args.Strategy)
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

func registerOptionalILangMCPTool(srv *mcp.Server, app *service.App, clientID string) {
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
		InputSchema: compactILangToolSchema(),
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

func normalizeMergeStrategy(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "ours", "keep_ours", "keep-ours", "target":
		return "ours"
	case "theirs", "keep_theirs", "keep-theirs", "incoming", "source":
		return "theirs"
	default:
		return strings.TrimSpace(raw)
	}
}

func firstNonEmptyMCP(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func registerActiveLawMCPResource(srv *mcp.Server, app *service.App) {
	srv.AddResourceTemplate(&mcp.ResourceTemplate{
		URITemplate: "nektar://spaces/{space}/active-law",
		Name:        "Space Rules",
		Description: "Fragment-backed PreToolUse & LawBook rules mechanically enforced by nektar gate for a Space.",
		MIMEType:    "application/json",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		sp := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(req.Params.URI, "nektar://spaces/"), "/active-law"))
		if sp == "" {
			sp = memengine.PersonalSpace
		}
		var laws []fragstore.ActiveLawRow
		var auth []fragstore.AuthorityFragmentRow
		if app != nil && app.DB != nil {
			laws = fragstore.ListActiveLawFragments(ctx, app.DB, sp)
			auth = fragstore.ListAuthorityFragments(ctx, app.DB, sp)
		}
		if laws == nil {
			laws = []fragstore.ActiveLawRow{}
		}
		if auth == nil {
			auth = []fragstore.AuthorityFragmentRow{}
		}
		b, _ := json.Marshal(map[string]any{"ok": true, "space": sp, "count": len(laws), "activeLaw": laws, "authority": auth})
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{URI: req.Params.URI, MIMEType: "application/json", Text: string(b)}},
		}, nil
	})
}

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

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"

	"github.com/kryptokrates/nektar-memory/internal/ilang"
	"github.com/kryptokrates/nektar-memory/internal/ingest"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

// NewMCPServer builds the universal 6-tool MCP server (remember, recall, groundedAnswer, verify, memory, ilang)
// compatible with both stdio (`nektar-memory mcp`) and Streamable HTTP (`/mcp`).
func NewMCPServer(app *service.App, version string) *mcp.Server {
	return NewMCPServerForClient(app, version, "mcp")
}

// NewMCPServerForClient constructs the 6-tool MCP server attributing access-log entries to clientID.
func NewMCPServerForClient(app *service.App, version, clientID string) *mcp.Server {
	if version == "" {
		version = "0.2.0"
	}
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		clientID = "mcp"
	}
	instructions := "nektar-memory provides encrypted, Git-versioned Markdown memory with BSV receipts and 100% offline MIT iLang v5.0 canon tools (zero central servers). Call `ilang` with action=`boot_packet` or `runtime` when working with iLang or Mem-Forever brain Spaces, and `recall` before answering factual questions."
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "nektar-memory",
		Version: version,
	}, &mcp.ServerOptions{
		Instructions: instructions,
	})

	// 1. remember
	type rememberArgs struct {
		Memory        string `json:"memory,omitempty" jsonschema:"Target Space name (defaults to 'personal')."`
		Text          string `json:"text" jsonschema:"Markdown or factual note text to save."`
		Path          string `json:"path,omitempty" jsonschema:"Optional relative Markdown path inside the Space."`
		Branch        string `json:"branch,omitempty" jsonschema:"Optional Git branch (defaults to 'main')."`
		CommitMessage string `json:"commitMessage,omitempty" jsonschema:"Optional Git commit message."`
		Public        bool   `json:"public,omitempty" jsonschema:"Set true to store unencrypted public note (default false = Private L25)."`
		Locked        bool   `json:"locked,omitempty" jsonschema:"Set true to seal at Locked L80 clearance."`
		Supersedes    int64  `json:"supersedes,omitempty" jsonschema:"Optional prior seq superseded by this note."`
		AutoAnchor    bool   `json:"autoAnchor,omitempty" jsonschema:"Set true to anchor immediately on BSV."`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "remember",
		Description: "Save a Git-versioned, encrypted Markdown note into a Space with optional BSV anchoring.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args rememberArgs) (*mcp.CallToolResult, any, error) {
		lvl := memengine.DefaultPrivateNoteLevel
		if args.Locked {
			lvl = memengine.LockedNoteLevel
		} else if args.Public {
			lvl = 0
		}
		res, err := app.Remember(ctx, clientID, memengine.RememberInput{
			Shard:         args.Memory,
			Branch:        args.Branch,
			Path:          args.Path,
			Text:          args.Text,
			CommitMessage: args.CommitMessage,
			Public:        args.Public,
			Level:         lvl,
			Supersedes:    args.Supersedes,
			AutoAnchor:    args.AutoAnchor,
		})
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res), res, nil
	})

	// 2. recall
	type recallArgs struct {
		Query    string `json:"query,omitempty" jsonschema:"Keyword or phrase query (uses FTS5 + verifiable recall)."`
		Memory   string `json:"memory,omitempty" jsonschema:"Optional Space name (omit to search all active Spaces)."`
		Branch   string `json:"branch,omitempty" jsonschema:"Optional Git branch name."`
		AtCommit string `json:"atCommit,omitempty" jsonschema:"Optional commit hash or tag (e.g. 'anchor/0') for time-travel recall."`
		Limit    int    `json:"limit,omitempty" jsonschema:"Max notes to return (default 12)."`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "recall",
		Description: "Recall saved Markdown notes across active Spaces via FTS5 keyword ranking, branch, or time-travel commit.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args recallArgs) (*mcp.CallToolResult, any, error) {
		items, err := app.Recall(ctx, service.RecallOptions{
			ClientID:             clientID,
			Space:                args.Memory,
			Query:                args.Query,
			Branch:               args.Branch,
			AtCommit:             args.AtCommit,
			Limit:                args.Limit,
			AllowUnanchoredDraft: true,
		})
		if err != nil {
			return nil, nil, err
		}
		out := map[string]any{"count": len(items), "notes": items}
		return jsonToolResult(out), out, nil
	})

	// 3. groundedAnswer
	type groundedArgs struct {
		Claims               []receipt.Claim `json:"claims" jsonschema:"Claims citing verified memory fragments or verbatim quotes."`
		AllowUnanchoredDraft bool            `json:"allowUnanchoredDraft,omitempty" jsonschema:"Allow grounding against local unanchored drafts."`
		AutoAnchor           bool            `json:"autoAnchor,omitempty" jsonschema:"Anchor cited Spaces and receipt immediately."`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "groundedAnswer",
		Description: "Verify factual claims against committed Space notes and emit a signed nektarr1.* receipt footer.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args groundedArgs) (*mcp.CallToolResult, any, error) {
		res, err := app.Engine.GroundedAnswer(ctx, memengine.GroundedAnswerInput{
			Claims:               args.Claims,
			AllowUnanchoredDraft: args.AllowUnanchoredDraft || true,
			AutoAnchor:           args.AutoAnchor,
		})
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res), res, nil
	})

	// 4. verify
	type verifyArgs struct {
		Token string `json:"token,omitempty" jsonschema:"nektarr1.* receipt token or 64-hex hash to verify."`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "verify",
		Description: "Verify a nektarr1.* receipt token locally (or via a connected nektar Robot Judge).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args verifyArgs) (*mcp.CallToolResult, any, error) {
		res, err := app.VerifyToken(ctx, args.Token)
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res), res, nil
	})

	// 5. memory (Git-versioned Spaces, sync, ingest, anchor, export)
	type memoryArgs struct {
		Action string `json:"action" jsonschema:"Action: list | log | diff | branch | merge | anchor | sync | ingest | forget | status | judge_status"`
		Memory string `json:"memory,omitempty" jsonschema:"Target Space name."`
		Branch string `json:"branch,omitempty" jsonschema:"Branch name."`
		Source string `json:"source,omitempty" jsonschema:"Source branch (for merge) or folder/file path (for sync/ingest)."`
		Seq    int64  `json:"seq,omitempty" jsonschema:"Fragment seq (for forget)."`
		From   string `json:"from,omitempty" jsonschema:"Base commit or branch (for diff)."`
		To     string `json:"to,omitempty" jsonschema:"Target commit or branch (for diff)."`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "memory",
		Description: "Manage Git-versioned Spaces: list, log, diff, branch, merge, anchor, sync Markdown workspace, ingest folders, forget, status, or check Nektar Judge bridge status.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args memoryArgs) (*mcp.CallToolResult, any, error) {
		act := strings.ToLower(strings.TrimSpace(args.Action))
		var out any
		var err error
		switch act {
		case "list":
			repos, lErr := app.Engine.ListRepos(ctx)
			err = lErr
			if err == nil {
				out = map[string]any{"count": len(repos), "spaces": repos}
			}
		case "log":
			commits, lErr := app.Engine.RepoLog(ctx, args.Memory, args.Branch, 50)
			err = lErr
			if err == nil {
				out = map[string]any{"count": len(commits), "commits": commits}
			}
		case "status":
			repos, _ := app.Engine.ListRepos(ctx)
			out = map[string]any{"judge": app.Judge.Health(ctx), "spaceCount": len(repos), "spaces": repos}
		case "diff":
			out, err = app.Engine.RepoDiff(ctx, args.Memory, args.From, args.To)
		case "branch":
			_, err = app.Engine.CreateBranch(ctx, args.Memory, args.Branch, args.From)
			out = map[string]any{"ok": err == nil, "space": args.Memory, "branch": args.Branch}
		case "merge":
			out, err = app.Engine.MergeBranchWithOptions(ctx, memengine.MergeBranchInput{
				Repo:         args.Memory,
				SourceBranch: args.Source,
				TargetBranch: args.Branch,
			})
		case "anchor":
			out, err = app.Engine.AnchorShard(ctx, args.Memory)
		case "sync":
			dir := args.Source
			if dir == "" {
				dir = "."
			}
			out, err = app.SyncWorkspace(ctx, dir, args.Memory, args.Branch)
		case "ingest":
			out, err = app.Ingest(ctx, ingest.Request{Source: args.Source, Repo: args.Memory, Branch: args.Branch})
		case "forget":
			err = app.Engine.Forget(ctx, args.Memory, args.Seq)
			if err == nil {
				_ = app.Index.DeleteFragment(ctx, args.Memory, args.Seq)
			}
			out = map[string]any{"ok": err == nil, "space": args.Memory, "seq": args.Seq}
		case "judge_status":
			out = app.Judge.Health(ctx)
		default:
			return nil, nil, fmt.Errorf("memory: unsupported action %q", args.Action)
		}
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(out), out, nil
	})

	// 6. ilang (100% offline MIT canon, validators, deterministic f_v5, and Mem-Forever brain boot/paste/handoff tools)
	type ilangArgs struct {
		Action         string             `json:"action" jsonschema:"Action: manifest | runtime | full | validate | lookup | soul | source_book | fv5 | boot_packet | paste_packet | handoff_review | confirm_exclude"`
		Text           string             `json:"text,omitempty" jsonschema:"iLang text to validate or candidate handoff/CURRENT.md markdown."`
		Query          string             `json:"query,omitempty" jsonschema:"Section query (for full), lexical term (for lookup), language en|zh|auto (for paste_packet), or excludeId (for confirm_exclude)."`
		Strict         bool               `json:"strict,omitempty" jsonschema:"Enable strict validation mode (warnings fail)."`
		Limit          int                `json:"limit,omitempty" jsonschema:"Maximum lookup hits (default 20)."`
		Space          string             `json:"space,omitempty" jsonschema:"Target brain Space (for boot_packet, paste_packet, handoff_review, or confirm_exclude)."`
		Branch         string             `json:"branch,omitempty" jsonschema:"Optional Git branch (default main)."`
		AcceptForOwner bool               `json:"acceptForOwner,omitempty" jsonschema:"Allow committing a for_owner handoff review explicitly."`
		AutoAnchor     bool               `json:"autoAnchor,omitempty" jsonschema:"Anchor accepted handoff milestone on BSV immediately."`
		Vector         map[string]float64 `json:"vector,omitempty" jsonschema:"11-dimension iLang v5.0 vector (int,cap,csq,rel,cer,aut,rev,evd,sov,ine,ext) for deterministic f_v5 evaluation."`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "ilang",
		Description: "100% offline MIT iLang v5.0 runtime, canon lookup, strict validator, deterministic f_v5 evaluator, ~400-token brain boot packet, zero-tool web-chat paste packet, ::EXCLUDE promotion, and cross-model handoff review (zero external network calls).",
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
		case "boot_packet":
			out, err = app.BuildSessionBootPacket(ctx, args.Space, 1800)
		case "paste_packet":
			out, err = app.BuildBrainPastePacket(ctx, args.Space, args.Branch, "", args.Query)
		case "handoff_review":
			out, err = app.ReviewAndCommitHandoff(ctx, "mcp", args.Space, args.Branch, args.Text, args.AcceptForOwner, args.AutoAnchor)
		case "confirm_exclude":
			out, err = app.ConfirmBrainExclude(ctx, args.Space, args.Branch, "", "", args.Query, args.AutoAnchor)
		default:
			return nil, nil, fmt.Errorf("ilang: unsupported action %q", args.Action)
		}
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(out), out, nil
	})

	return srv
}

func jsonToolResult(v any) *mcp.CallToolResult {
	b, _ := json.MarshalIndent(v, "", "  ")
	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: string(b)},
		},
	}
}

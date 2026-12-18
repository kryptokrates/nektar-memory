package server

import (
	"context"
	"encoding/json"
	"errors"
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
	instructions := "nektar-memory manages encrypted, Git-versioned Markdown Memory Spaces (notes, plans, drafts, branches, diffs, merges, tags, time-travel recall, and signed nektarr1.* receipts) plus 100% offline iLang v5.0 tools. Use `remember` to save a note (branch-aware, L0/L25/L80), `recall` to search or time-travel (`atCommit`), `groundedAnswer` to issue a signed receipt over cited notes, and `memory` for Space & Git operations (`list|log|branches|read|diff|branch|merge|tag|tags|forget|anchor|sync|ingest|promote_to_judge|status|judge_status`). For formal yes/no rule enforcement (PROVEN/DENIED verdicts), promote facts via `memory(action='promote_to_judge')` or use the connected Nektar Robot Judge."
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
		Query           string `json:"query,omitempty" jsonschema:"Keyword or phrase query (uses FTS5 + verifiable recall)."`
		Memory          string `json:"memory,omitempty" jsonschema:"Optional Space name (omit to search all active Spaces)."`
		Branch          string `json:"branch,omitempty" jsonschema:"Optional Git branch name."`
		AtCommit        string `json:"atCommit,omitempty" jsonschema:"Optional commit hash or tag (e.g. 'anchor/0') for time-travel recall."`
		Limit           int    `json:"limit,omitempty" jsonschema:"Max notes to return (default 12)."`
		IncludeGraph    bool   `json:"includeGraph,omitempty" jsonschema:"Expand top matches by 1-hop Obsidian [[wikilink]] and backlink neighbors."`
		IncludeSessions bool   `json:"includeSessions,omitempty" jsonschema:"Include matching auto-captured coding-session capsules alongside notes."`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "recall",
		Description: "Recall saved Markdown notes across active Spaces via FTS5 keyword ranking, optional 1-hop [[wikilink]] graph expansion, optional coding-session capsules, branch, or time-travel commit.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args recallArgs) (*mcp.CallToolResult, any, error) {
		items, err := app.Recall(ctx, service.RecallOptions{
			ClientID:             clientID,
			Space:                args.Memory,
			Query:                args.Query,
			Branch:               args.Branch,
			AtCommit:             args.AtCommit,
			Limit:                args.Limit,
			AllowUnanchoredDraft: true,
			IncludeGraph:         args.IncludeGraph,
			IncludeSessions:      args.IncludeSessions,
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

	// 5. memory (Git-versioned Spaces, branches, diffs, merges, tags, read, sync, ingest, anchor, promote_to_judge, sessions, graph, consolidate)
	type memoryArgs struct {
		Action      string            `json:"action" jsonschema:"Action: list | log | branches | read | diff | branch | merge | tag | tags | forget | anchor | sync | attach_vault | vaults | ingest | promote_to_judge | sessions | promote_session | graph | backlinks | consolidate | status | judge_status"`
		Memory      string            `json:"memory,omitempty" jsonschema:"Target Space name."`
		Branch      string            `json:"branch,omitempty" jsonschema:"Branch name (target branch for merge, new branch for branch, or branch to inspect)."`
		Path        string            `json:"path,omitempty" jsonschema:"Relative file path inside the Space (for read, promote_session, backlinks, or promote_to_judge)."`
		AtCommit    string            `json:"atCommit,omitempty" jsonschema:"Optional commit hash/prefix or tag name (for read or tag)."`
		Source      string            `json:"source,omitempty" jsonschema:"Source branch (for merge or branch base alias), folder/file path (for sync/ingest), search query (for sessions), or sessionId (for promote_session)."`
		From        string            `json:"from,omitempty" jsonschema:"Base commit or branch (for diff or branch)."`
		To          string            `json:"to,omitempty" jsonschema:"Target commit or branch (for diff)."`
		Strategy    string            `json:"strategy,omitempty" jsonschema:"Optional 3-way merge conflict resolution strategy: 'ours' (keep target branch, e.g. main) or 'theirs' (keep incoming source branch)."`
		Resolutions map[string]string `json:"resolutions,omitempty" jsonschema:"Optional explicit per-path resolved file contents for 3-way merge conflicts (map of relative path -> merged markdown text)."`
		Tag         string            `json:"tag,omitempty" jsonschema:"Signed Git tag name (for action='tag')."`
		Message     string            `json:"message,omitempty" jsonschema:"Optional commit, merge, or tag message."`
		TargetShard string            `json:"targetShard,omitempty" jsonschema:"Optional target Robot Judge Rulebook name (for action='promote_to_judge')."`
		Seq         int64             `json:"seq,omitempty" jsonschema:"Fragment seq (for forget or backlinks)."`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "memory",
		Description: "Manage Git-versioned Memory Spaces: list, log, branches, read exact file, diff, branch, merge (supports strategy='ours'|'theirs' or explicit resolutions[path] for 3-way conflicts), tag/tags, forget/shred, anchor, sync/ingest, promote_to_judge, sessions/promote_session, [[wikilink]] graph/backlinks, zero-LLM consolidate, status, or judge_status.",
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
		case "branches":
			brs, bErr := app.ListSpaceBranches(args.Memory)
			err = bErr
			if err == nil {
				out = map[string]any{"space": args.Memory, "count": len(brs), "branches": brs}
			}
		case "read":
			out, err = app.ReadSpaceFile(ctx, args.Memory, args.Branch, args.AtCommit, args.Path, false)
		case "status":
			repos, _ := app.Engine.ListRepos(ctx)
			out = map[string]any{"judge": app.Judge.Health(ctx), "spaceCount": len(repos), "spaces": repos}
		case "diff":
			entries, dErr := app.DiffSpaceWithText(ctx, args.Memory, args.From, args.To, false)
			err = dErr
			if err == nil {
				out = map[string]any{"space": args.Memory, "from": args.From, "to": args.To, "count": len(entries), "changes": entries}
			}
		case "branch":
			baseRef := strings.TrimSpace(args.From)
			if baseRef == "" {
				baseRef = strings.TrimSpace(args.Source)
			}
			ref, bErr := app.Engine.CreateBranch(ctx, args.Memory, args.Branch, baseRef)
			err = bErr
			if err == nil {
				out = map[string]any{"ok": true, "space": args.Memory, "branch": ref.Branch, "headCommit": ref.HeadCommit, "from": baseRef}
			}
		case "merge":
			strategy := normalizeMergeStrategy(args.Strategy)
			targetBranch := strings.TrimSpace(args.Branch)
			if targetBranch == "" {
				targetBranch = "main"
			}
			mRes, mErr := app.Engine.MergeBranchWithOptions(ctx, memengine.MergeBranchInput{
				Repo:         args.Memory,
				SourceBranch: args.Source,
				TargetBranch: targetBranch,
				Message:      args.Message,
				Strategy:     strategy,
				Resolutions:  args.Resolutions,
			})
			if mErr != nil && errors.Is(mErr, memengine.ErrMergeConflict) && mRes != nil {
				// Return structured conflict details (including oursText & theirsText) plus ready-to-invoke
				// resolveWith templates so the agent resolves conflicts in 1 follow-up call with zero guessing.
				out = map[string]any{
					"ok":             false,
					"conflict":       true,
					"error":          mErr.Error(),
					"space":          args.Memory,
					"sourceBranch":   args.Source,
					"targetBranch":   targetBranch,
					"baseCommitHash": mRes.BaseCommitHash,
					"conflicts":      mRes.Conflicts,
					"hint":           "Re-run memory(action='merge') in one call with strategy='ours' (keep target branch), strategy='theirs' (keep incoming source branch), or resolutions[path] with merged text.",
					"resolveWith": map[string]any{
						"ours": map[string]any{
							"action":   "merge",
							"memory":   args.Memory,
							"source":   args.Source,
							"branch":   targetBranch,
							"strategy": "ours",
						},
						"theirs": map[string]any{
							"action":   "merge",
							"memory":   args.Memory,
							"source":   args.Source,
							"branch":   targetBranch,
							"strategy": "theirs",
						},
					},
				}
				err = nil
			} else {
				if mErr == nil && targetBranch == "main" {
					app.ProjectSpaceToAttachedVault(ctx, args.Memory)
				}
				out, err = mRes, mErr
			}
		case "tag":
			ref := strings.TrimSpace(args.AtCommit)
			if ref == "" {
				ref = strings.TrimSpace(args.Branch)
			}
			out, err = app.Engine.CreateTag(ctx, args.Memory, args.Tag, ref, args.Message)
		case "tags":
			tags, tErr := app.Engine.ListTags(args.Memory)
			err = tErr
			if err == nil {
				out = map[string]any{"space": args.Memory, "count": len(tags), "tags": tags}
			}
		case "anchor":
			out, err = app.Engine.AnchorShard(ctx, args.Memory)
		case "sync":
			dir := args.Source
			if dir == "" {
				dir = "."
			}
			out, err = app.SyncWorkspace(ctx, dir, args.Memory, args.Branch)
		case "attach_vault":
			out, err = app.AttachVault(ctx, args.Source, args.Memory)
		case "vaults":
			vs := app.ListAttachedVaults()
			out = map[string]any{"count": len(vs), "vaults": vs}
		case "ingest":
			out, err = app.Ingest(ctx, ingest.Request{Source: args.Source, Repo: args.Memory, Branch: args.Branch})
		case "forget":
			err = app.Engine.Forget(ctx, args.Memory, args.Seq)
			if err == nil {
				_ = app.Index.DeleteFragment(ctx, args.Memory, args.Seq)
			}
			out = map[string]any{"ok": err == nil, "space": args.Memory, "seq": args.Seq}
		case "promote_to_judge":
			res, extracted, pErr := app.SyncMarkdownFactsToJudgeExt(ctx, args.Memory, args.Path, args.TargetShard, false)
			err = pErr
			if err == nil {
				out = map[string]any{"ok": true, "space": args.Memory, "extracted": extracted, "result": res}
			}
		case "sessions":
			caps, sErr := app.Index.SearchSessions(ctx, args.Source, args.Memory, 25)
			err = sErr
			if err == nil {
				out = map[string]any{"count": len(caps), "sessions": caps}
			}
		case "promote_session":
			out, err = app.PromoteSessionToNote(ctx, clientID, args.Source, args.Memory, args.Path)
		case "graph":
			out, err = app.SpaceGraph(ctx, args.Memory, args.Branch)
		case "backlinks":
			out, err = app.NoteConnections(ctx, args.Memory, args.Seq, args.Path)
		case "consolidate":
			out, err = app.ConsolidateSpace(ctx, args.Memory, args.Branch, 0)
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

func jsonToolResult(v any) *mcp.CallToolResult {
	b, _ := json.MarshalIndent(v, "", "  ")
	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: string(b)},
		},
	}
}

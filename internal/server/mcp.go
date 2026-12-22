package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"

	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/ilang"
	"github.com/kryptokrates/nektar-memory/internal/ingest"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

// NewMCPServer builds the MECE Shared Brain MCP server (`remember`, `recall`, `groundedAnswer`, `memory`, plus `verify`
// when run standalone; `ilang` v5.0 spec validator is opt-in via NEKTAR_MCP_ENABLE_ILANG=1)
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
	instructions := "nektar-memory manages your Shared Brain: encrypted, Git-versioned Markdown Spaces shared across Claude Code, Cursor, Codex, Gemini, Obsidian, Hermes, and OpenClaw — with <2 ms drift checks, Locked Vault secret isolation, and signed nektarr1.* receipts. Access Zones: Public, Working Memory (default), and Locked Vault (secrets hidden from search, chat bots, and exports). Use `remember` to save or supersede (`supersedes`) a note, `recall` to search or time-travel (`atCommit`), `groundedAnswer` to issue a signed receipt over cited notes, and `memory` for Space, Git, hygiene, Secret Door handle discovery, and handoff operations (`list|status|hygiene|doors|read|log|branches|branch|diff|merge|tag|tags|forget|refute|confirm|consolidate|graph|backlinks|sessions|promote_session|ingest|materialize|anchor|promote_to_judge|share|adopt|boot_packet|paste_packet|handoff_review|issue_keyring|rotate_epoch|export_zip|import_zip`). For deterministic Immune System rules (`PROVEN`/`DENIED`/`UNPROVABLE`), promote facts via `memory(action='promote_to_judge')` or use the connected Nektar Immune System (:18420)."
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "nektar-memory",
		Version: version,
	}, &mcp.ServerOptions{
		Instructions: instructions,
	})

	// 1. remember
	type rememberArgs struct {
		Memory        string `json:"memory,omitempty" jsonschema:"Space name (default: personal)"`
		Text          string `json:"text" jsonschema:"Note text to save"`
		Path          string `json:"path,omitempty" jsonschema:"Optional .md path"`
		Branch        string `json:"branch,omitempty" jsonschema:"Git branch (default: main)"`
		CommitMessage string `json:"commitMessage,omitempty"`
		CWD           string `json:"cwd,omitempty" jsonschema:"Optional workspace directory to bind <2ms code-drift checks"`
		Origin        string `json:"origin,omitempty" jsonschema:"Write origin channel (local|web|telegram|discord|cron|import)"`
		Public        bool   `json:"public,omitempty" jsonschema:"Public zone (default: Working Memory)"`
		Locked        bool   `json:"locked,omitempty" jsonschema:"Locked Vault secret"`
		Supersedes    int64  `json:"supersedes,omitempty"`
		AutoAnchor    bool   `json:"autoAnchor,omitempty"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "remember",
		Description: "Save a private encrypted note into a Memory Space (default: personal).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args rememberArgs) (*mcp.CallToolResult, any, error) {
		lvl := memengine.DefaultPrivateNoteLevel
		if args.Locked {
			lvl = memengine.LockedNoteLevel
		} else if args.Public {
			lvl = 0
		}
		sp := strings.TrimSpace(args.Memory)
		if sp == "" {
			sp = memengine.PersonalSpace
		}
		if strings.TrimSpace(args.CWD) != "" {
			_ = app.Index.BindSpaceRepoRoot(ctx, sp, args.CWD)
		}
		effClient := clientID
		var src string
		if orig := strings.TrimSpace(args.Origin); orig != "" {
			src = orig
			effClient = orig + ":" + clientID
		}
		res, err := app.Remember(ctx, effClient, memengine.RememberInput{
			Shard:         sp,
			Branch:        args.Branch,
			Path:          args.Path,
			Text:          args.Text,
			Source:        src,
			CommitMessage: args.CommitMessage,
			Public:        args.Public,
			Level:         lvl,
			Supersedes:    args.Supersedes,
			AutoAnchor:    args.AutoAnchor,
		})
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	// 2. recall
	type recallArgs struct {
		Query           string `json:"query,omitempty" jsonschema:"Search query"`
		Memory          string `json:"memory,omitempty" jsonschema:"Space name (omit for all)"`
		Branch          string `json:"branch,omitempty"`
		AtCommit        string `json:"atCommit,omitempty"`
		Limit           int    `json:"limit,omitempty"`
		IncludeGraph    bool   `json:"includeGraph,omitempty" jsonschema:"Include 1-hop [[wikilinks]]"`
		IncludeSessions bool   `json:"includeSessions,omitempty"`
		ExcludeStale    bool   `json:"excludeStale,omitempty" jsonschema:"Omit notes whose cited repo files were deleted"`
		SkipDriftCheck  bool   `json:"skipDriftCheck,omitempty" jsonschema:"Opt out of automatic <2ms code-drift warning banners"`
		CWD             string `json:"cwd,omitempty" jsonschema:"Optional workspace directory for <2ms freshness checks"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "recall",
		Description: "Search saved Markdown notes across Spaces (with automatic <2ms code-drift checks and optional [[wikilink]] graph).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args recallArgs) (*mcp.CallToolResult, any, error) {
		items, err := app.Recall(ctx, service.RecallOptions{
			ClientID:             clientID,
			Space:                args.Memory,
			Query:                args.Query,
			CWD:                  args.CWD,
			Branch:               args.Branch,
			AtCommit:             args.AtCommit,
			Limit:                args.Limit,
			AllowUnanchoredDraft: true,
			IncludeGraph:         args.IncludeGraph,
			IncludeSessions:      args.IncludeSessions,
			ExcludeStale:         args.ExcludeStale,
			SkipDriftCheck:       args.SkipDriftCheck,
		})
		if err != nil {
			return nil, nil, err
		}
		out := map[string]any{"count": len(items), "notes": items}
		return jsonToolResult(out)
	})

	// 3. groundedAnswer
	type groundedArgs struct {
		Claims               []receipt.Claim `json:"claims" jsonschema:"Claims citing verified memory fragments or verbatim quotes."`
		AllowUnanchoredDraft bool            `json:"allowUnanchoredDraft,omitempty" jsonschema:"Allow grounding against local unanchored drafts."`
		AutoAnchor           bool            `json:"autoAnchor,omitempty" jsonschema:"Anchor cited Spaces and receipt immediately."`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "groundedAnswer",
		Description: "Verify claims against cited notes and emit a signed nektarr1.* receipt.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"claims"},
			"properties": map[string]any{
				"claims":               map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "Claims with text and citations"},
				"allowUnanchoredDraft": map[string]any{"type": "boolean"},
				"autoAnchor":           map[string]any{"type": "boolean"},
			},
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args groundedArgs) (*mcp.CallToolResult, any, error) {
		res, err := app.Engine.GroundedAnswer(ctx, memengine.GroundedAnswerInput{
			Claims:               args.Claims,
			Principal:            guard.Principal{Type: "Agent", ID: "mcp:" + clientID, Level: memengine.DefaultPrivateNoteLevel},
			AllowUnanchoredDraft: args.AllowUnanchoredDraft,
			AutoAnchor:           args.AutoAnchor,
		})
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	// 4. verify
	type verifyArgs struct {
		Token string `json:"token,omitempty" jsonschema:"nektarr1.* receipt token or 64-hex hash to verify."`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "verify",
		Description: "Verify a nektarr1.* receipt token locally (or via a connected nektar Immune System at :18420).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args verifyArgs) (*mcp.CallToolResult, any, error) {
		res, err := app.VerifyToken(ctx, args.Token)
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	// 5. memory (MECE Space, Git, hygiene, Secret Door handles, and session handoffs)
	type memoryArgs struct {
		Action      string            `json:"action" jsonschema:"list|status|hygiene|doors|read|log|branches|branch|diff|merge|tag|tags|forget|refute|confirm|consolidate|graph|backlinks|sessions|promote_session|ingest|materialize|anchor|promote_to_judge|share|adopt|boot_packet|paste_packet|handoff_review|issue_keyring|rotate_epoch|export_zip|import_zip"`
		Memory      string            `json:"memory,omitempty" jsonschema:"Space name"`
		Branch      string            `json:"branch,omitempty"`
		Path        string            `json:"path,omitempty"`
		Format      string            `json:"format,omitempty" jsonschema:"auto|md|obsidian|txt|llms-txt"`
		AtCommit    string            `json:"atCommit,omitempty"`
		Source      string            `json:"source,omitempty"`
		From        string            `json:"from,omitempty"`
		To          string            `json:"to,omitempty"`
		Strategy    string            `json:"strategy,omitempty" jsonschema:"ours|theirs"`
		Resolutions map[string]string `json:"resolutions,omitempty"`
		Tag         string            `json:"tag,omitempty"`
		Message     string            `json:"message,omitempty"`
		Text        string            `json:"text,omitempty"`
		Query       string            `json:"query,omitempty"`
		TargetShard string            `json:"targetShard,omitempty"`
		MinEpoch    uint64            `json:"minEpoch,omitempty"`
		MaxEpoch    uint64            `json:"maxEpoch,omitempty"`
		PublicOnly  bool              `json:"publicOnly,omitempty"`
		ZipBase64   string            `json:"zipBase64,omitempty"`
		Seq         int64             `json:"seq,omitempty"`
		DryRun      bool              `json:"dryRun,omitempty"`
		Force       bool              `json:"force,omitempty"`
		Unseal      bool              `json:"unseal,omitempty"`
		AutoAnchor  bool              `json:"autoAnchor,omitempty"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "memory",
		Description: "Manage Git-versioned Memory Spaces, branches/merges, hygiene diagnostics, secret-free Secret Door (`bsecret://`) handle discovery, and session handoff packets.",
		InputSchema: compactMemoryToolSchema(),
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
			statusMap := map[string]any{"judge": app.Judge.Health(ctx), "spaceCount": len(repos), "spaces": repos}
			if hyg, hErr := app.HygieneSummary(ctx); hErr == nil && hyg != nil {
				statusMap["hygiene"] = hyg
			}
			out = statusMap
		case "hygiene":
			out, err = app.HygieneSummary(ctx)
		case "doors":
			out = listSecretFreeDoorHandles(app, args.Memory)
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
			if app.Judge != nil && app.Judge.PolicyGateEnabled() {
				if _, gErr := app.Judge.CheckPolicyGate(ctx, "write", clientID, args.Memory, "merge:"+args.Source+"->"+targetBranch); gErr != nil {
					err = gErr
					break
				}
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
		case "ingest":
			out, err = app.Ingest(ctx, ingest.Request{Source: args.Source, Repo: args.Memory, Branch: args.Branch})
		case "materialize":
			out, err = app.MaterializeSafe(ctx, service.MaterializeInput{
				Space:      args.Memory,
				Branch:     args.Branch,
				OutPath:    args.Source,
				FilterPath: args.Path,
				Format:     args.Format,
				AtRef:      args.AtCommit,
				Force:      args.Force,
				Unseal:     args.Unseal,
			})
		case "forget":
			if app.Judge != nil && app.Judge.PolicyGateEnabled() {
				if _, gErr := app.Judge.CheckPolicyGate(ctx, "forget", clientID, args.Memory, fmt.Sprintf("seq:%d", args.Seq)); gErr != nil {
					err = gErr
					break
				}
			}
			err = app.Engine.Forget(ctx, args.Memory, args.Seq)
			if err == nil {
				_ = app.Index.DeleteFragment(ctx, args.Memory, args.Seq)
			}
			out = map[string]any{"ok": err == nil, "space": args.Memory, "seq": args.Seq}
		case "supersede":
			body := firstNonEmptyMCP(args.Text, args.Message)
			out, err = app.Supersede(ctx, clientID, args.Memory, args.Seq, body, args.Source)
		case "refute":
			out, err = app.Supersede(ctx, clientID, args.Memory, args.Seq, "", firstNonEmptyMCP(args.Message, args.Text))
		case "confirm":
			err = app.ConfirmNote(ctx, clientID, args.Memory, args.Seq)
			if err == nil {
				out = map[string]any{"ok": true, "space": args.Memory, "seq": args.Seq, "status": "owner_confirmed"}
			}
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
		case "share", "share_preview":
			out, err = app.Share(ctx, service.ShareRequest{
				Space:     args.Memory,
				Branch:    args.Branch,
				SessionID: args.Source,
				Seq:       args.Seq,
				Text:      firstNonEmptyMCP(args.Text, args.Message),
				DryRun:    args.DryRun || act == "share_preview",
			})
		case "adopt":
			out, err = app.AdoptProofCard(ctx, service.AdoptRequest{
				Source: args.Source,
				Space:  args.Memory,
				Branch: args.Branch,
			})
		case "graph":
			out, err = app.SpaceGraph(ctx, args.Memory, args.Branch)
		case "backlinks":
			out, err = app.NoteConnections(ctx, args.Memory, args.Seq, args.Path)
		case "consolidate":
			out, err = app.ConsolidateSpace(ctx, args.Memory, args.Branch, 0)
		case "judge_status":
			out = app.Judge.Health(ctx)
		case "issue_keyring":
			out, err = app.IssueScopedBrainKeyRing(ctx, service.ScopedBrainKeyRingInput{
				Space:      args.Memory,
				PublicOnly: args.PublicOnly,
				MinEpoch:   args.MinEpoch,
				MaxEpoch:   args.MaxEpoch,
			})
		case "rotate_epoch":
			ep, rErr := app.RotateSpaceEpoch(args.Memory)
			err = rErr
			if err == nil {
				out = map[string]any{"ok": true, "space": args.Memory, "newEpoch": ep}
			}
		case "export_zip":
			kr, kErr := app.IssueScopedBrainKeyRing(ctx, service.ScopedBrainKeyRingInput{
				Space:      args.Memory,
				PublicOnly: args.PublicOnly,
				MinEpoch:   args.MinEpoch,
				MaxEpoch:   args.MaxEpoch,
			})
			if kErr != nil {
				err = kErr
			} else {
				zipBytes, man, eErr := app.ExportScopedBrainZip(ctx, args.Memory, kr)
				err = eErr
				if err == nil {
					out = map[string]any{"ok": true, "manifest": man, "keyRing": kr, "zipBase64": encodeBase64(zipBytes)}
				}
			}
		case "verify_zip":
			raw, dErr := decodeBase64(args.ZipBase64)
			if dErr != nil {
				err = dErr
			} else {
				out, err = service.VerifyScopedBrainZip(raw, args.Source)
			}
		case "import_zip":
			raw, dErr := decodeBase64(args.ZipBase64)
			if dErr != nil {
				err = dErr
			} else {
				out, err = app.ImportScopedBrainZip(ctx, raw, args.Memory, args.Source)
			}
		case "boot_packet":
			out, err = app.BuildSessionBootPacket(ctx, args.Memory, 1800)
		case "paste_packet":
			out, err = app.BuildBrainPastePacket(ctx, args.Memory, args.Branch, "", firstNonEmptyMCP(args.Query, args.Message))
		case "handoff_review":
			out, err = app.ReviewAndCommitHandoff(ctx, clientID, args.Memory, args.Branch, firstNonEmptyMCP(args.Text, args.Message), false, args.AutoAnchor)
		default:
			return nil, nil, fmt.Errorf("memory: unsupported action %q", args.Action)
		}
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(out)
	})

	// 6. ilang (opt-in specialist iLang v5.0 validator/canon tool via NEKTAR_MCP_ENABLE_ILANG=1 so
	// everyday agents keep a clean 4-tool Shared Brain + 5-tool Immune System MECE surface)
	if strings.TrimSpace(os.Getenv("NEKTAR_MCP_ENABLE_ILANG")) == "1" {
		registerOptionalILangMCPTool(srv, app, clientID)
	}

	return srv
}

func registerOptionalILangMCPTool(srv *mcp.Server, app *service.App, clientID string) {
	type ilangArgs struct {
		Action         string             `json:"action" jsonschema:"manifest|runtime|full|validate|lookup|soul|source_book|fv5|boot_packet|paste_packet|handoff_review|confirm_exclude"`
		Text           string             `json:"text,omitempty"`
		Query          string             `json:"query,omitempty"`
		Strict         bool               `json:"strict,omitempty"`
		Limit          int                `json:"limit,omitempty"`
		Space          string             `json:"space,omitempty"`
		Branch         string             `json:"branch,omitempty"`
		AcceptForOwner bool               `json:"acceptForOwner,omitempty"`
		AutoAnchor     bool               `json:"autoAnchor,omitempty"`
		Vector         map[string]float64 `json:"vector,omitempty"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "ilang",
		Description: "Offline iLang v5.0 validator, lookup, and deterministic f_v5 evaluator.",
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
		case "boot_packet":
			out, err = app.BuildSessionBootPacket(ctx, args.Space, 1800)
		case "paste_packet":
			out, err = app.BuildBrainPastePacket(ctx, args.Space, args.Branch, "", args.Query)
		case "handoff_review":
			out, err = app.ReviewAndCommitHandoff(ctx, clientID, args.Space, args.Branch, args.Text, false, args.AutoAnchor)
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

func firstNonEmptyMCP(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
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
	vault := strings.TrimSpace(rawVault)
	if vault == "" {
		vault = "brain"
	}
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

func compactMemoryToolSchema() map[string]any {
	return map[string]any{
		"type":     "object",
		"required": []string{"action"},
		"properties": map[string]any{
			"action":      map[string]any{"type": "string", "description": "list|status|hygiene|doors|read|log|branches|branch|diff|merge|tag|tags|forget|refute|confirm|consolidate|graph|backlinks|sessions|promote_session|ingest|materialize|anchor|promote_to_judge|share|adopt|boot_packet|paste_packet|handoff_review|issue_keyring|rotate_epoch|export_zip|import_zip"},
			"memory":      map[string]any{"type": "string", "description": "Space name"},
			"branch":      map[string]any{"type": "string"},
			"path":        map[string]any{"type": "string"},
			"format":      map[string]any{"type": "string"},
			"atCommit":    map[string]any{"type": "string"},
			"source":      map[string]any{"type": "string"},
			"from":        map[string]any{"type": "string"},
			"to":          map[string]any{"type": "string"},
			"strategy":    map[string]any{"type": "string"},
			"resolutions": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
			"tag":         map[string]any{"type": "string"},
			"message":     map[string]any{"type": "string"},
			"text":        map[string]any{"type": "string"},
			"query":       map[string]any{"type": "string"},
			"targetShard": map[string]any{"type": "string"},
			"minEpoch":    map[string]any{"type": "integer"},
			"maxEpoch":    map[string]any{"type": "integer"},
			"publicOnly":  map[string]any{"type": "boolean"},
			"zipBase64":   map[string]any{"type": "string"},
			"seq":         map[string]any{"type": "integer"},
			"dryRun":      map[string]any{"type": "boolean"},
			"force":       map[string]any{"type": "boolean"},
			"unseal":      map[string]any{"type": "boolean"},
			"autoAnchor":  map[string]any{"type": "boolean"},
		},
	}
}

func compactILangToolSchema() map[string]any {
	return map[string]any{
		"type":     "object",
		"required": []string{"action"},
		"properties": map[string]any{
			"action":     map[string]any{"type": "string", "description": "manifest|runtime|full|validate|lookup|soul|source_book|fv5|boot_packet|paste_packet|handoff_review|confirm_exclude"},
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

func jsonToolResult(v any) (*mcp.CallToolResult, any, error) {
	// Compact single-copy JSON (no indentation bloat, no duplicate StructuredContent wire payload).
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

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/mattn/go-isatty"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"

	"github.com/kryptokrates/nektar-memory/internal/dock"
	"github.com/kryptokrates/nektar-memory/internal/ingest"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/mdsync"
	"github.com/kryptokrates/nektar-memory/internal/server"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

var version = "0.1.0"

type globalFlags struct {
	dataDir          string
	testnet          bool
	memoryNet        bool
	walletMode       string
	addr             string
	judgeURL         string
	judgeBearerToken string
	requireJudgeGate bool
	judgePolicyShard string
}

func (g globalFlags) network() string {
	if g.memoryNet {
		return "memory"
	}
	if g.testnet {
		return "testnet"
	}
	return "main"
}

func (g globalFlags) listenAddr() string {
	if strings.TrimSpace(g.addr) != "" {
		return g.addr
	}
	if g.testnet {
		return "127.0.0.1:18432"
	}
	return "127.0.0.1:18422"
}

func (g globalFlags) appConfig() service.Config {
	judgeURL := strings.TrimSpace(g.judgeURL)
	if judgeURL == "" {
		judgeURL = strings.TrimSpace(os.Getenv("NEKTAR_JUDGE_URL"))
	}
	bearer := strings.TrimSpace(g.judgeBearerToken)
	if bearer == "" {
		bearer = strings.TrimSpace(os.Getenv("NEKTAR_JUDGE_TOKEN"))
	}
	return service.Config{
		DataDir:          g.dataDir,
		Network:          g.network(),
		WalletMode:       g.walletMode,
		JudgeURL:         judgeURL,
		JudgeBearerToken: bearer,
		RequireJudgeGate: g.requireJudgeGate || os.Getenv("NEKTAR_REQUIRE_JUDGE_GATE") == "1",
		JudgePolicyShard: g.judgePolicyShard,
	}
}

func main() {
	// Standard Git Remote Helper argv0 dispatch: invoking a copy/symlink named `git-remote-nektar(.exe)`
	// routes directly into `nektar://` remote-helper protocol so `git push nektar main` works natively!
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe"))
	if base == "git-remote-nektar" || strings.HasPrefix(base, "git-remote-nektar+") {
		if err := cmdRemoteHelper(os.Args[1:]); err != nil {
			fmt.Fprintf(os.Stderr, "git-remote-nektar: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "nektar-memory: %v\n", err)
		os.Exit(1)
	}
}

func bindGlobalFlags(fs *flag.FlagSet, g *globalFlags) {
	fs.StringVar(&g.dataDir, "data-dir", os.Getenv("NEKTAR_MEMORY_DATA_DIR"), "Data directory (default ~/.nektar-memory/main or /test)")
	fs.BoolVar(&g.testnet, "testnet", false, "Use BSV Testnet (:18432, ~/.nektar-memory/test)")
	fs.BoolVar(&g.memoryNet, "memory-net", false, "Use ephemeral in-memory chain for offline/local testing")
	fs.StringVar(&g.walletMode, "wallet", os.Getenv("NEKTAR_WALLET"), "Wallet custody mode: embedded (default) | client (BSV Desktop)")
	fs.StringVar(&g.addr, "addr", "", "HTTP listen address (default 127.0.0.1:18422 main / :18432 testnet)")
	fs.StringVar(&g.addr, "listen", "", "Alias for -addr")
	fs.StringVar(&g.judgeURL, "judge-url", "", "Optional co-located/remote nektar Robot Judge URL (e.g. http://127.0.0.1:18420)")
	fs.StringVar(&g.judgeBearerToken, "judge-token", "", "Optional bearer token for local nektar Judge")
	fs.BoolVar(&g.requireJudgeGate, "require-judge-gate", false, "Require nektar Robot Judge PROVEN verdict before unsealing [!LOCKED] blocks or private exports")
	fs.StringVar(&g.judgePolicyShard, "judge-policy-shard", "governance", "Law Book shard queried by policy gates")
}

func run(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage()
		return nil
	}
	cmd := args[0]
	rest := args[1:]

	switch cmd {
	case "version":
		fmt.Printf("nektar-memory %s\n", version)
		return nil
	case "serve", "up":
		return cmdServe(rest)
	case "mcp":
		return cmdMCP(rest)
	case "sync":
		return cmdSync(rest)
	case "watch":
		return cmdWatch(rest)
	case "unseal":
		return cmdUnseal(rest)
	case "remember":
		return cmdRemember(rest)
	case "recall":
		return cmdRecall(rest)
	case "ask", "query":
		return cmdAsk(rest)
	case "sessions":
		return cmdSessions(rest)
	case "ground":
		return cmdGround(rest)
	case "verify":
		return cmdVerify(rest)
	case "repo":
		return cmdRepo(rest)
	case "ingest":
		return cmdIngest(rest)
	case "import":
		return cmdImport(rest)
	case "dock":
		return cmdDock(rest)
	case "hook":
		return cmdHook(rest)
	case "judge":
		return cmdJudge(rest)
	case "brain":
		return cmdBrain(rest)
	case "ilang":
		return cmdILang(rest)
	case "doors":
		return cmdDoors(rest)
	case "remote-helper":
		return cmdRemoteHelper(rest)
	case "remote-install":
		return cmdRemoteInstall(rest)
	case "status":
		return cmdStatus(rest, false)
	case "wallet":
		return cmdStatus(rest, true)
	default:
		return fmt.Errorf("unknown command %q (run 'nektar-memory help')", cmd)
	}
}

func printUsage() {
	fmt.Println(`nektar-memory — Encrypted, Secret-Safe, Git-Versioned Markdown Memory for AI Agents

Usage:
  nektar-memory <command> [flags]

Core Commands:
  serve | up    Start headless local HTTP API & MCP server (:18422)
  mcp           Run stdio MCP server (remember, recall, groundedAnswer, verify, memory, ilang)
  remember      Save an encrypted, Git-versioned Markdown note into a Space
  recall        Search notes (~10 ms SQLite FTS5, -graph 1-hop [[wikilinks]], -sessions, -at commit)
  ask           Search notes + 1-hop [[wikilinks]] + auto-captured coding sessions in one command
  sessions      Manage passive coding-session capsules: list | search | show | promote | forget
  brain         Structured Markdown brains: init | check | consolidate | boot | paste | handoff | sign-handoff | install-push-guard
  doors         Encrypted Secret Doors: harvest | add | unlock | otp | verify | status | enroll-device | revoke-device
  sync | watch  Sync or continuously watch a Markdown folder with > [!LOCK] vault encryption
  unseal        Unseal [!LOCKED] vault blocks back to disk (operator-only; optional Judge gate)
  ground        Verify claims against cited notes and emit a signed nektarr1.* receipt
  verify        Verify a .zip memory archive, .md file with receipts, or nektarr1.* token offline
  repo          Manage Spaces: list | log | diff | branch | merge | anchor | export | markdown
  remote-install Install git-remote-nektar so standard 'git push' works with encrypted nektar:// remotes
  ingest|import Ingest folders or import Markdown, ChatGPT .zip, Claude .zip, or DeepSeek .zip
  dock | hook   Connect Claude, Cursor, Codex, Gemini, Hermes & 16+ AI clients with <20 ms hooks
  ilang | judge Offline MIT iLang v5.0 validator & optional Nektar Safety Rule Engine bridge
  status|wallet Show local memory status (free 0-sat timestamping by default; 'wallet' for optional funding)
  version       Print version`)
}

func openApp(ctx context.Context, g globalFlags) (*service.App, error) {
	return service.Open(ctx, g.appConfig())
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func cmdServe(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	addr := g.listenAddr()
	mdsync.SetLocalVaultBaseURL("http://" + addr)
	srv := server.New(app, version)
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()
	fmt.Fprintf(os.Stderr, "nektar-memory %s listening on http://%s (network=%s dataDir=%s)\n", version, addr, app.Network, app.DataDir)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func cmdMCP(args []string) error {
	var g globalFlags
	var clientID string
	var enableMarket bool
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&clientID, "client", "mcp", "Client identifier for access logging (e.g. hermes, claude, cursor)")
	fs.BoolVar(&enableMarket, "enable-market", false, "Accepted for dock config compatibility")
	if err := fs.Parse(args); err != nil {
		return err
	}
	_ = enableMarket
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	mcpSrv := server.NewMCPServerForClient(app, version, clientID)
	return mcpSrv.Run(ctx, &mcp.StdioTransport{})
}

func cmdSync(args []string) error {
	var g globalFlags
	var space, branch string
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&space, "space", "", "Target Space name (auto-derived from git repo/folder if omitted)")
	fs.StringVar(&branch, "branch", "main", "Target Git branch")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dir := "."
	if fs.NArg() > 0 {
		dir = fs.Arg(0)
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	rep, err := app.SyncWorkspace(ctx, dir, space, branch)
	if err != nil {
		return err
	}
	return printJSON(rep)
}

func cmdWatch(args []string) error {
	var g globalFlags
	var space, branch string
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&space, "space", "", "Target Space name")
	fs.StringVar(&branch, "branch", "main", "Target Git branch")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dir := "."
	if fs.NArg() > 0 {
		dir = fs.Arg(0)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	eng, err := mdsync.NewEngine(mdsync.Config{
		Memory:  app.Engine,
		RootDir: dir,
		Repo:    space,
		Branch:  branch,
		DataDir: app.DataDir,
	})
	if err != nil {
		return err
	}
	stopWatch, err := eng.StartWatcher(ctx, func(wErr error) {
		fmt.Fprintf(os.Stderr, "nektar-memory watch error: %v\n", wErr)
	})
	if err != nil {
		return err
	}
	defer func() { _ = stopWatch() }()
	fmt.Fprintf(os.Stderr, "nektar-memory watching %s (space=%s branch=%s)...\n", dir, eng.Repo(), branch)
	<-ctx.Done()
	return nil
}

func cmdUnseal(args []string) error {
	var g globalFlags
	var space, actor string
	fs := flag.NewFlagSet("unseal", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&space, "space", "", "Space name for optional Judge policy gate")
	fs.StringVar(&actor, "actor", "owner", "Operator actor identity")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: nektar-memory unseal [flags] <file.md>")
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	n, gate, err := app.UnsealFile(ctx, fs.Arg(0), actor, space)
	if err != nil {
		return err
	}
	return printJSON(map[string]any{"ok": true, "unsealedBlocks": n, "judgeGate": gate})
}

func cmdRemember(args []string) error {
	var g globalFlags
	var space, branch, relPath, msg, text string
	var public, locked, anchor bool
	fs := flag.NewFlagSet("remember", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&space, "space", memengine.PersonalSpace, "Target Space")
	fs.StringVar(&branch, "branch", "main", "Branch")
	fs.StringVar(&relPath, "path", "", "Optional Markdown path inside Space")
	fs.StringVar(&msg, "message", "", "Commit message")
	fs.StringVar(&text, "text", "", "Note text")
	fs.BoolVar(&public, "public", false, "Store unencrypted public note")
	fs.BoolVar(&locked, "locked", false, "Seal at Locked L80 tier")
	fs.BoolVar(&anchor, "anchor", false, "Anchor immediately on BSV")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(text) == "" && fs.NArg() > 0 {
		text = strings.Join(fs.Args(), " ")
	}
	if strings.TrimSpace(text) == "" {
		return errors.New("note text is required (-text or positional argument)")
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	lvl := memengine.ResolveUserNoteLevel(0, public, "", locked)
	res, err := app.Remember(ctx, "cli", memengine.RememberInput{
		Shard:         space,
		Branch:        branch,
		Path:          relPath,
		Text:          text,
		CommitMessage: msg,
		Public:        public,
		Level:         lvl,
		AutoAnchor:    anchor,
	})
	if err != nil {
		return err
	}
	return printJSON(res)
}

func cmdRecall(args []string) error {
	var g globalFlags
	var space, branch, atCommit, query string
	var limit int
	var includeLocked, includeGraph, includeSessions bool
	fs := flag.NewFlagSet("recall", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&space, "space", "", "Space name (omit to search all active Spaces)")
	fs.StringVar(&branch, "branch", "", "Branch name")
	fs.StringVar(&atCommit, "at", "", "Time-travel commit hash or tag")
	fs.StringVar(&query, "query", "", "Search query")
	fs.IntVar(&limit, "limit", 12, "Max results")
	fs.BoolVar(&includeLocked, "locked", false, "Include Locked L80 notes (owner clearance)")
	fs.BoolVar(&includeGraph, "graph", false, "Expand top matches by 1-hop [[wikilink]] and backlink neighbors")
	fs.BoolVar(&includeSessions, "sessions", false, "Include matching auto-captured coding-session capsules")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if query == "" && fs.NArg() > 0 {
		query = strings.Join(fs.Args(), " ")
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	items, err := app.Recall(ctx, service.RecallOptions{
		ClientID:             "cli",
		Space:                space,
		Query:                query,
		Branch:               branch,
		AtCommit:             atCommit,
		Limit:                limit,
		AllowUnanchoredDraft: true,
		IncludeLocked:        includeLocked,
		IncludeGraph:         includeGraph,
		IncludeSessions:      includeSessions,
		OwnerView:            true,
	})
	if err != nil {
		return err
	}
	return printJSON(items)
}

func cmdGround(args []string) error {
	var g globalFlags
	var space, claimText string
	var seq int64
	var anchor bool
	fs := flag.NewFlagSet("ground", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&space, "space", memengine.PersonalSpace, "Cited Space")
	fs.Int64Var(&seq, "seq", 0, "Cited fragment seq")
	fs.StringVar(&claimText, "claim", "", "Exact claim text to verify")
	fs.BoolVar(&anchor, "anchor", false, "Anchor receipt immediately")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if claimText == "" || seq <= 0 {
		return errors.New("usage: nektar-memory ground -space <space> -seq <n> -claim <text>")
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	res, err := app.Engine.GroundedAnswer(ctx, memengine.GroundedAnswerInput{
		Claims: []receipt.Claim{{
			Text:  claimText,
			Cites: []receipt.FragmentRef{{Shard: space, Seq: seq}},
		}},
		AllowUnanchoredDraft: true,
		AutoAnchor:           anchor,
	})
	if err != nil {
		return err
	}
	return printJSON(res)
}

func cmdVerify(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: nektar-memory verify [flags] <archive.zip|file.md|nektarr1.token>")
	}
	target := fs.Arg(0)
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	printVerify := func(res *service.VerifyResult) error {
		if pErr := printJSON(res); pErr != nil {
			return pErr
		}
		if res != nil && !res.OK {
			reason := strings.TrimSpace(res.Reason)
			if reason == "" && res.ArchiveReport != nil {
				reason = strings.TrimSpace(res.ArchiveReport.Reason)
			}
			if reason == "" {
				reason = "verification failed"
			}
			return fmt.Errorf("verify: %s", reason)
		}
		return nil
	}

	if strings.HasPrefix(target, "nektarr1.") {
		res, err := app.VerifyToken(ctx, target)
		if err != nil {
			return err
		}
		return printVerify(res)
	}
	raw, rErr := os.ReadFile(target)
	if rErr != nil {
		res, err := app.VerifyToken(ctx, target)
		if err != nil {
			return err
		}
		return printVerify(res)
	}
	if strings.EqualFold(filepath.Ext(target), ".zip") {
		res, err := app.VerifyArchiveBytes(ctx, raw)
		if err != nil {
			return err
		}
		return printVerify(res)
	}
	res, err := app.VerifyMarkdownFile(ctx, raw)
	if err != nil {
		return err
	}
	return printVerify(res)
}

func cmdRepo(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: nektar-memory repo <list|log|diff|branch|merge|anchor|export|markdown> [flags]")
	}
	sub := args[0]
	var g globalFlags
	var space, branch, from, to, outFile string
	var includePrivate bool
	fs := flag.NewFlagSet("repo "+sub, flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&space, "space", "", "Target Space")
	fs.StringVar(&branch, "branch", "main", "Branch name")
	fs.StringVar(&from, "from", "", "Base branch/commit")
	fs.StringVar(&to, "to", "", "Target branch/commit")
	fs.StringVar(&outFile, "out", "", "Output file path (for export/markdown)")
	fs.BoolVar(&includePrivate, "private", false, "Include private notes in .zip export (owner-only)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	switch sub {
	case "list":
		repos, err := app.Engine.ListRepos(ctx)
		if err != nil {
			return err
		}
		return printJSON(repos)
	case "log":
		commits, err := app.Engine.RepoLog(ctx, space, branch, 50)
		if err != nil {
			return err
		}
		return printJSON(commits)
	case "diff":
		diff, err := app.Engine.RepoDiff(ctx, space, from, to)
		if err != nil {
			return err
		}
		return printJSON(diff)
	case "branch":
		if _, err := app.Engine.CreateBranch(ctx, space, branch, from); err != nil {
			return err
		}
		return printJSON(map[string]any{"ok": true, "space": space, "branch": branch})
	case "merge":
		res, err := app.Engine.MergeBranchWithOptions(ctx, memengine.MergeBranchInput{Repo: space, SourceBranch: from, TargetBranch: branch})
		if err != nil {
			return err
		}
		return printJSON(res)
	case "anchor":
		batch, err := app.Engine.AnchorShard(ctx, space)
		if err != nil {
			return err
		}
		return printJSON(batch)
	case "export":
		zipBytes, res, err := app.ExportSpaceArchive(ctx, space, branch, "owner", includePrivate)
		if err != nil {
			return err
		}
		if outFile == "" {
			outFile = filepath.Base(space) + ".nektar-space.zip"
		}
		if err := os.WriteFile(outFile, zipBytes, 0o600); err != nil {
			return err
		}
		return printJSON(map[string]any{"ok": true, "out": outFile, "bytes": len(zipBytes), "export": res})
	case "markdown":
		md, err := app.ExportFlatMarkdown(ctx, space, branch)
		if err != nil {
			return err
		}
		if outFile != "" {
			if err := os.WriteFile(outFile, md, 0o600); err != nil {
				return err
			}
			return printJSON(map[string]any{"ok": true, "out": outFile, "bytes": len(md)})
		}
		_, err = os.Stdout.Write(md)
		return err
	default:
		return fmt.Errorf("unknown repo subcommand %q", sub)
	}
}

func cmdIngest(args []string) error {
	var g globalFlags
	var space, branch string
	var dryRun, public bool
	fs := flag.NewFlagSet("ingest", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&space, "space", "", "Target Space")
	fs.StringVar(&branch, "branch", "main", "Branch")
	fs.BoolVar(&dryRun, "dry-run", false, "Preview without writing")
	fs.BoolVar(&public, "public", false, "Ingest as public (scrubbed)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: nektar-memory ingest [flags] <dir-or-file>")
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	res, err := app.Ingest(ctx, ingest.Request{
		Source: fs.Arg(0),
		Repo:   space,
		Branch: branch,
		DryRun: dryRun,
		Public: public,
	})
	if err != nil {
		return err
	}
	return printJSON(res)
}

func cmdImport(args []string) error {
	var g globalFlags
	var space string
	var dryRun bool
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&space, "space", "", "Target Space override")
	fs.BoolVar(&dryRun, "dry-run", false, "Preview without committing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: nektar-memory import [flags] <file.md|file.txt|chatgpt.zip|claude.zip>")
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	rep, err := app.ImportSource(ctx, fs.Arg(0), space, dryRun)
	if err != nil {
		return err
	}
	return printJSON(rep)
}

func cmdDock(args []string) error {
	var projectDir string
	var dryRun, uninstall, list bool
	fs := flag.NewFlagSet("dock", flag.ContinueOnError)
	fs.StringVar(&projectDir, "project", "", "Write portable repo-scoped .mcp.json (nektar-memory) + .agents/skills into directory")
	fs.BoolVar(&dryRun, "dry-run", false, "Preview changes without writing")
	fs.BoolVar(&uninstall, "uninstall", false, "Remove nektar-memory configuration")
	fs.BoolVar(&list, "list", false, "List all detected compatible clients")
	if err := fs.Parse(args); err != nil {
		return err
	}
	home, _ := os.UserHomeDir()
	if list {
		return printJSON(dock.DetectAll(home))
	}
	exe, _ := os.Executable()
	opts := dock.Options{Home: home, ExePath: exe, Dry: dryRun, Uninstall: uninstall}
	if strings.TrimSpace(projectDir) != "" {
		return printJSON(dock.ApplyProjectMemory(projectDir, opts))
	}
	return printJSON(dock.Apply(opts, fs.Args()))
}

func cmdHook(args []string) error {
	var g globalFlags
	var client, event string
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&client, "client", "universal", "Client identifier")
	fs.StringVar(&event, "event", "", "Hook event name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	_ = client
	_ = event
	return runHookFastOrInProcess(context.Background(), g, fs.Args())
}

func cmdJudge(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: nektar-memory judge <status|sync-facts|adjudicate> [flags]")
	}
	sub := args[0]
	var g globalFlags
	var shard, queryAtom string
	var anchor bool
	fs := flag.NewFlagSet("judge "+sub, flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&shard, "shard", "", "Target Law Book shard")
	fs.StringVar(&queryAtom, "query", "", "Query atom for adjudication")
	fs.BoolVar(&anchor, "anchor", false, "Anchor Law Book after syncing facts")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if g.judgeURL == "" && os.Getenv("NEKTAR_JUDGE_URL") == "" {
		g.judgeURL = judgebridge.DefaultJudgeURL
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	switch sub {
	case "status":
		return printJSON(app.Judge.Health(ctx))
	case "sync-facts":
		if fs.NArg() == 0 {
			return errors.New("usage: nektar-memory judge sync-facts [flags] <file.md>")
		}
		res, ex, err := app.SyncMarkdownFactsToJudge(ctx, fs.Arg(0), shard, anchor)
		if err != nil {
			return err
		}
		return printJSON(map[string]any{"ok": true, "extracted": ex, "result": res})
	case "adjudicate":
		if strings.TrimSpace(queryAtom) == "" {
			return errors.New("usage: nektar-memory judge adjudicate -shard <shard> -query <atom>")
		}
		res, err := app.Judge.Adjudicate(ctx, judgebridge.AdjudicateRequest{
			Shard:     shard,
			QueryAtom: queryAtom,
		})
		if err != nil {
			return err
		}
		return printJSON(res)
	default:
		return fmt.Errorf("unknown judge subcommand %q", sub)
	}
}

func cmdStatus(args []string, showWallet bool) error {
	var g globalFlags
	var asJSON, verbose bool
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.BoolVar(&asJSON, "json", false, "Emit machine-readable JSON")
	fs.BoolVar(&verbose, "verbose", false, "Include optional wallet and funding details")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	bal := app.Port.BalanceSats()
	addr, _ := app.Port.FundAddress()
	repos, _ := app.Engine.ListRepos(ctx)
	sessCount := app.Index.CountSessions(ctx, "")
	jh := app.Judge.Health(ctx)
	payload := map[string]any{
		"app":          "nektar-memory",
		"version":      version,
		"network":      app.Network,
		"dataDir":      app.DataDir,
		"identityPub":  app.Port.IdentityPubHex(),
		"address":      addr,
		"balanceSats":  bal,
		"spaceCount":   len(repos),
		"sessionCount": sessCount,
		"judge":        jh,
	}
	isTTY := isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd())
	if asJSON || !isTTY {
		return printJSON(payload)
	}
	fmt.Printf("nektar-memory v%s (%s)\n", version, app.DataDir)
	fmt.Printf("  spaces       : %d encrypted Git Space(s)\n", len(repos))
	fmt.Printf("  sessions     : %d auto-captured coding session(s)\n", sessCount)
	if jh.Connected {
		fmt.Printf("  rule engine  : connected (%s)\n", jh.BaseURL)
	} else {
		fmt.Printf("  rule engine  : standalone local mode (pair with 'nektar serve' for hard safety gates)\n")
	}
	if showWallet || verbose || bal > 0 {
		fmt.Printf("  wallet       : %s (%d sats)\n", addr, bal)
	} else {
		fmt.Printf("  timestamping : free automatic mode (0-sat sponsored; run 'nektar-memory wallet' for optional self-funding)\n")
	}
	return nil
}

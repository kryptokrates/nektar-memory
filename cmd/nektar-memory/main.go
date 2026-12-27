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
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gofrs/flock"
	"github.com/mattn/go-isatty"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"

	"github.com/kryptokrates/nektar-memory/internal/dock"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/server"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

var version = "1.3.0-rc.2"

type globalFlags struct {
	dataDir          string
	testnet          bool
	memoryNet        bool
	offline          bool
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
		JudgeURL:         judgeURL,
		JudgeBearerToken: bearer,
		RequireJudgeGate: g.requireJudgeGate || os.Getenv("NEKTAR_REQUIRE_JUDGE_GATE") == "1",
		JudgePolicyShard: g.judgePolicyShard,
	}
}

func main() {
	// Git Remote Helper argv0 dispatch (`git-remote-nektar`).
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe"))
	if base == "git-remote-nektar" || strings.HasPrefix(base, "git-remote-nektar+") {
		if err := cmdRemoteHelper(os.Args[1:]); err != nil {
			fmt.Fprintf(os.Stderr, "git-remote-nektar: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintf(os.Stderr, "nektar-memory: %v\n", err)
		os.Exit(1)
	}
}

func bindGlobalFlags(fs *flag.FlagSet, g *globalFlags) {
	fs.StringVar(&g.dataDir, "data-dir", os.Getenv("NEKTAR_MEMORY_DATA_DIR"), "Data directory (default ~/.nektar-memory/main or /test)")
	fs.BoolVar(&g.testnet, "testnet", false, "Use BSV Testnet (:18432, ~/.nektar-memory/test)")
	fs.BoolVar(&g.memoryNet, "memory-net", false, "Use ephemeral in-memory chain for offline/local testing")
	fs.BoolVar(&g.offline, "offline", false, "Run strictly offline (no Hub discovery, background anchoring, or external network I/O)")
	fs.StringVar(&g.addr, "addr", "", "HTTP listen address (default 127.0.0.1:18422 main / :18432 testnet)")
	fs.StringVar(&g.addr, "listen", "", "Alias for -addr")
	fs.StringVar(&g.judgeURL, "judge-url", "", "Optional co-located/remote Nektar Rules URL (e.g. http://127.0.0.1:18420)")
	fs.StringVar(&g.judgeBearerToken, "judge-token", "", "Optional bearer token for local Nektar engine")
	fs.BoolVar(&g.requireJudgeGate, "require-judge-gate", false, "Require Nektar Rules PROVEN verdict before unsealing > [!LOCK] blocks or private exports")
	fs.StringVar(&g.judgePolicyShard, "judge-policy-space", "governance", "Rules Space queried by policy gates")
	fs.StringVar(&g.judgePolicyShard, "judge-policy-shard", "governance", "Alias for -judge-policy-space")
}

func run(args []string) error {
	if len(args) == 0 {
		if isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd()) {
			return cmdPulse()
		}
		printUsage()
		return nil
	}
	if args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		if len(args) > 1 && (args[1] == "--all" || args[1] == "-a" || args[1] == "all") {
			printUsageAll()
			return nil
		}
		printUsage()
		return nil
	}
	if args[0] == "--help-all" {
		printUsageAll()
		return nil
	}
	cmd := args[0]
	rest := args[1:]

	switch cmd {
	case "version":
		fmt.Printf("nektar-memory %s\n", version)
		return nil
	case "setup", "init":
		return cmdSetup(rest)
	case "demo":
		return cmdDemo(rest)
	case "share":
		return cmdShare(rest)
	case "proof":
		return cmdProof(rest)
	case "handoff":
		return cmdHandoff(rest)
	case "adopt":
		return cmdAdopt(rest)
	case "recent", "today":
		return cmdRecent(rest)
	case "undo":
		return cmdUndo(rest)
	case "up":
		return cmdUp(rest)
	case "down":
		return cmdDown(rest)
	case "serve":
		return cmdServe(rest)
	case "mcp":
		return cmdMCP(rest)
	case "materialize":
		return cmdMaterialize(rest)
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
	case "fragment", "lineage", "explore", "backlinks":
		return cmdExplore(cmd, rest)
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
	case "memory", "brain":
		return cmdBrain(rest)
	case "memory-pack", "brain-pack", "keyring":
		return cmdBrainPack(rest)
	case "ilang":
		return cmdILang(rest)
	case "doors":
		return cmdDoors(rest)
	case "vault-log":
		return cmdVaultLog(rest)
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

func openApp(ctx context.Context, g globalFlags) (*service.App, error) {
	return service.Open(ctx, g.appConfig())
}

func acquireDaemonInstanceLock(cfg service.Config, testnet bool) (func(), error) {
	if cfg.InMemory {
		return func() {}, nil
	}
	lockDir := strings.TrimSpace(cfg.DataDir)
	if lockDir == "" {
		home, _ := os.UserHomeDir()
		sub := "main"
		if testnet {
			sub = "test"
		}
		lockDir = filepath.Join(home, ".nektar-memory", sub)
	}
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir data dir: %w", err)
	}
	instLock := flock.New(filepath.Join(lockDir, "instance.lock"))
	locked, err := instLock.TryLock()
	if err != nil {
		return nil, fmt.Errorf("acquire instance lock (%s): %w", instLock.Path(), err)
	}
	if !locked {
		return nil, fmt.Errorf("another nektar-memory daemon already holds %s (stop it first or pass -data-dir)", instLock.Path())
	}
	return func() { _ = instLock.Unlock() }, nil
}
func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
func cmdServe(args []string) error {
	var g globalFlags
	var ipcCfg server.IPCFlags
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	server.BindIPCFlags(fs, &ipcCfg)
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if g.offline {
		_ = os.Setenv("NEKTAR_OFFLINE", "1")
	}

	cfg := g.appConfig()
	unlockInst, err := acquireDaemonInstanceLock(cfg, g.testnet)
	if err != nil {
		return err
	}
	defer unlockInst()

	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	if !cfg.InMemory && strings.TrimSpace(app.DataDir) != "" {
		pidFile := filepath.Join(app.DataDir, "daemon.pid")
		_ = os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600)
		defer func() { _ = os.Remove(pidFile) }()
	}

	srv := server.New(app, version)
	if ep := strings.TrimSpace(ipcCfg.Endpoint); ep != "" {
		return srv.ListenAndServeIPC(ctx, ep, ipcCfg.AllowSID, ipcCfg.AllowUID)
	}
	addr := g.listenAddr()
	httpSrv := &http.Server{Addr: addr, Handler: srv, ReadHeaderTimeout: 10 * time.Second}
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()
	fmt.Fprintf(os.Stderr, "nektar-memory %s listening on http://%s (network=%s dataDir=%s)\n", version, addr, app.Network, app.DataDir)
	listenErr := httpSrv.ListenAndServe()
	<-shutdownDone // guarantee in-flight HTTP handlers finish before defer app.Close()
	if listenErr != nil && !errors.Is(listenErr, http.ErrServerClosed) {
		return listenErr
	}
	return nil
}

func cmdMCP(args []string) error {
	var g globalFlags
	var clientID string
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&clientID, "client", "mcp", "Client identifier for access logging (e.g. claude, cursor, codex, hermes)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if g.offline {
		_ = os.Setenv("NEKTAR_OFFLINE", "1")
	}
	if bridged, bErr := tryBridgeMCPToLiveDaemon(ctx, g, clientID); bridged || bErr != nil {
		return bErr
	}
	if !g.memoryNet {
		unlockInst, lErr := acquireDaemonInstanceLock(g.appConfig(), g.testnet)
		if lErr != nil {
			return lErr
		}
		defer unlockInst()
	}

	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	mcpSrv := server.NewMCPServerForClient(app, version, clientID)
	return mcpSrv.Run(ctx, &mcp.StdioTransport{})
}

func tryBridgeMCPToLiveDaemon(ctx context.Context, g globalFlags, clientID string) (bool, error) {
	if g.memoryNet {
		return false, nil
	}
	baseURL := "http://" + g.listenAddr()
	live := probeDaemonHealth(ctx, baseURL, 100*time.Millisecond)
	if !live && os.Getenv("NEKTAR_NO_AUTOSTART") != "1" && os.Getenv("CI") == "" {
		if _, _, _, sErr := ensureMemoryDaemonRunning(ctx, g); sErr == nil {
			live = probeDaemonHealth(ctx, baseURL, 250*time.Millisecond)
		}
	}
	if !live {
		return false, nil
	}
	tok := server.ReadLocalMemoryHTTPToken(resolveDefaultDataDir(g))
	return true, server.BridgeStdioToHTTPWithClient(ctx, os.Stdin, os.Stdout, baseURL, tok, clientID)
}

func cmdRemember(args []string) error {
	var g globalFlags
	var space, domain, branch, relPath, msg, text string
	var public, locked, anchor, dryRun, exclude, allProjects, enforceGate bool
	var why, useInstead string
	fs := flag.NewFlagSet("remember", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&space, "space", memengine.PersonalSpace, "Target Space")
	fs.StringVar(&domain, "domain", "", "Optional fragment lattice domain")
	fs.StringVar(&branch, "branch", "main", "Branch")
	fs.StringVar(&relPath, "path", "", "Optional Markdown path inside Space")
	fs.StringVar(&msg, "message", "", "Commit message")
	fs.StringVar(&text, "text", "", "Fragment text")
	fs.BoolVar(&public, "public", false, "Store unencrypted public fragment")
	fs.BoolVar(&locked, "locked", false, "Seal in Vault Access Level")
	fs.BoolVar(&anchor, "anchor", false, "Anchor immediately on BSV")
	fs.BoolVar(&dryRun, "dry-run", false, "Preview [!LOCK] siphons, Secret Door swaps, and policy verdict without saving")
	fs.BoolVar(&exclude, "exclude", false, "Save a durable Ruled Out (::EXCLUDE) card so future sessions stop repeating a bad idea")
	fs.StringVar(&why, "why", "", "Reason this idea was ruled out (used with -exclude)")
	fs.StringVar(&useInstead, "instead", "", "Optional preferred alternative (used with -exclude)")
	fs.BoolVar(&allProjects, "all-projects", false, "Store Ruled Out card across all projects (personal Space)")
	fs.BoolVar(&enforceGate, "enforce-gate", false, "Also enforce Ruled Out card in nektar gate (blocks tool calls)")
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
	if exclude {
		reason := strings.TrimSpace(why)
		if reason == "" {
			reason = strings.TrimSpace(msg)
		}
		res, eErr := app.SaveRuledOut(ctx, "cli", service.RuledOutInput{
			Space: space, Domain: domain, AllProjects: allProjects,
			Rejected: text, Reason: reason,
			UseInstead: useInstead, EnforceGate: enforceGate, Public: public,
		})
		if eErr != nil {
			return eErr
		}
		return printJSON(res)
	}
	res, err := app.RunRememberCLI(ctx, service.CLIRememberRequest{
		Space: space, Domain: domain, Branch: branch, RelPath: relPath,
		Msg: msg, Text: text, Public: public, Locked: locked, Anchor: anchor, DryRun: dryRun,
	})
	if err != nil {
		return err
	}
	return printJSON(res)
}

func cmdRecall(args []string) error {
	var g globalFlags
	var r service.CLIRecallRequest
	fs := flag.NewFlagSet("recall", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&r.Space, "space", "", "Space name (omit to search all active Spaces)")
	fs.StringVar(&r.Domain, "domain", "", "Optional fragment domain filter")
	fs.StringVar(&r.Branch, "branch", "", "Branch name")
	fs.StringVar(&r.AtCommit, "at", "", "Time-travel commit hash or tag")
	fs.StringVar(&r.Query, "query", "", "Search query")
	fs.StringVar(&r.Since, "since", "", "Lower time bound (7d, 24h, ISO date, or Unix sec)")
	fs.StringVar(&r.Until, "until", "", "Upper time bound")
	fs.StringVar(&r.ViewAs, "as", "", "Simulate viewer (owner|claude|cursor|hermes|untrusted|keyring:<root>)")
	fs.IntVar(&r.Limit, "limit", 12, "Max results")
	fs.BoolVar(&r.Explain, "explain", false, "Include per-arm RRF signal scores and secret-free suppression counts")
	fs.BoolVar(&r.IncludeLocked, "locked", false, "Include Vault Access Level fragments (owner clearance)")
	fs.BoolVar(&r.IncludeGraph, "graph", false, "Expand top matches by 1-hop [[wikilink]] and backlink neighbors")
	fs.BoolVar(&r.IncludeSessions, "sessions", false, "Include matching auto-captured coding-session capsules")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if r.Query == "" && fs.NArg() > 0 {
		r.Query = strings.Join(fs.Args(), " ")
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	out, err := app.RunAskOrRecallCLI(ctx, r)
	if err != nil {
		return err
	}
	return printJSON(out)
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
	fs.BoolVar(&anchor, "anchor", false, "Anchor proof immediately")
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
	var dryRun, public, authority bool
	fs := flag.NewFlagSet("ingest", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&space, "space", "", "Target Space")
	fs.StringVar(&branch, "branch", "main", "Branch")
	fs.BoolVar(&dryRun, "dry-run", false, "Preview without writing")
	fs.BoolVar(&public, "public", false, "Ingest as public (scrubbed)")
	fs.BoolVar(&authority, "authority", false, "Pin ingested fragments as owner Pinned Rules (§9)")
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
	res, err := app.RunIngestCLI(ctx, service.CLIIngestRequest{
		Src: fs.Arg(0), Space: space, Branch: branch, DryRun: dryRun, Public: public, Authority: authority,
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
	fs.StringVar(&shard, "shard", "", "Target Rules shard")
	fs.StringVar(&queryAtom, "query", "", "Query atom for adjudication")
	fs.BoolVar(&anchor, "anchor", false, "Anchor Rules after syncing facts")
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
	fmt.Printf("nektar-memory v%s\n", version)
	fmt.Printf("  spaces       : %d encrypted memory Space(s)\n", len(repos))
	fmt.Printf("  work logs    : %d auto-captured agent session(s)\n", sessCount)
	if jh.Connected {
		fmt.Printf("  safety rules : connected (%s)\n", jh.BaseURL)
	}
	if showWallet || verbose {
		fmt.Printf("  data dir     : %s\n", app.DataDir)
		fmt.Printf("  wallet       : %s (%d sats)\n", addr, bal)
	} else {
		fmt.Printf("  sealing      : automatic background Clock Anchoring active (run 'nektar-memory share' for a Delegated Graph Instance)\n")
	}
	return nil
}

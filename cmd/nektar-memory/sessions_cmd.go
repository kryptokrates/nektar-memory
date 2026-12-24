package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/kryptokrates/nektar-memory/internal/hooks"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func resolveDefaultDataDir(g globalFlags) string {
	if d := strings.TrimSpace(g.dataDir); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	if home == "" {
		return ""
	}
	sub := "main"
	if g.testnet {
		sub = "test"
	}
	return filepath.Join(home, ".nektar-memory", sub)
}

func resolveLocalDaemonToken(dataDir string) string {
	for _, k := range []string{"NEKTAR_MEMORY_TOKEN", "NEKTAR_HTTP_TOKEN"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	if strings.TrimSpace(dataDir) == "" {
		return ""
	}
	if raw, err := os.ReadFile(filepath.Join(dataDir, "http-token")); err == nil {
		return strings.TrimSpace(string(raw))
	}
	return ""
}

// runHookFastOrInProcess probes a live loopback `nektar-memory serve` daemon (<35 ms) so active IDE/CLI
// coding sessions execute hooks in <20 ms over HTTP without opening SQLite or chain ports, falling back
// cleanly to InProcessBackend when no daemon is running.
func runHookFastOrInProcess(ctx context.Context, g globalFlags, runnerArgs []string) error {
	if len(runnerArgs) > 0 && strings.EqualFold(runnerArgs[0], "verify-receipt") {
		// Codex legacy `notify` argv invocation (`hook verify-receipt --codex <json>`): accept gracefully without reading stdin.
		return nil
	}
	isCodex := false
	for _, a := range runnerArgs {
		if strings.Contains(strings.ToLower(a), "codex") {
			isCodex = true
		}
	}
	if len(runnerArgs) > 0 && strings.HasPrefix(runnerArgs[0], "-") {
		runnerArgs = append([]string{"run"}, runnerArgs...)
	}
	if !g.memoryNet {
		baseURL := "http://" + g.listenAddr()
		tok := resolveLocalDaemonToken(resolveDefaultDataDir(g))
		if httpBackend, ok := hooks.ProbeDaemonHTTPBackend(ctx, baseURL, tok); ok {
			runner := hooks.NewRunner(httpBackend)
			if code := runner.Run(ctx, runnerArgs, os.Stdin, os.Stdout, os.Stderr); code != 0 {
				return fmt.Errorf("hook exited with code %d", code)
			}
			return nil
		}
		// Silently start the local background memory daemon so subsequent tool steps run in <20 ms
		// and automatic 20s timestamping stays active without requiring a separate terminal window.
		if os.Getenv("NEKTAR_NO_AUTOSTART") != "1" && os.Getenv("CI") == "" && strings.TrimSpace(g.dataDir) == "" && !strings.Contains(strings.ToLower(os.Args[0]), ".test") {
			_, _ = spawnMemoryDaemonBackground(g)
		}
	}
	app, err := openApp(ctx, g)
	if err != nil {
		// Fail-open (matching DeclarativeHookManifest FailOpen): Codex requires empty stdout when
		// no decision fields are valid; other JSON hook hosts accept `{}`.
		if !isCodex {
			_, _ = fmt.Fprintln(os.Stdout, "{}")
		}
		return nil
	}
	defer func() { _ = app.Close() }()
	backend := hooks.NewInProcessBackendWithIndex(app.Engine, app.Index, app.Grace)
	backend.RememberNote = app.Remember
	backend.OnWorkPromoted = app.WriteLatestAutoProofCard
	backend.BuildPRProof = func(ctx context.Context, space, sessionID, cwd string) (string, int, error) {
		res, bErr := app.BuildGitHubPRProofBlock(ctx, service.ShareRequest{
			Space:     space,
			SessionID: sessionID,
			CWD:       cwd,
		})
		if bErr != nil || res == nil {
			return "", 0, bErr
		}
		return res.MarkdownBlock, res.SecretsScrubbed, nil
	}
	runner := hooks.NewRunner(backend)
	if code := runner.Run(ctx, runnerArgs, os.Stdin, os.Stdout, os.Stderr); code != 0 {
		return fmt.Errorf("hook exited with code %d", code)
	}
	return nil
}

func cmdSessions(args []string) error {
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
		rest = args[1:]
	}
	var g globalFlags
	var space, query, targetPath string
	var limit int
	fs := flag.NewFlagSet("sessions "+sub, flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&space, "space", "", "Filter or target Space name")
	fs.StringVar(&query, "query", "", "Search query (for list/search)")
	fs.StringVar(&targetPath, "path", "", "Target Markdown path inside Space (for promote)")
	fs.IntVar(&limit, "limit", 20, "Max sessions to return")
	if err := fs.Parse(rest); err != nil {
		return err
	}

	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	switch sub {
	case "list", "search":
		if query == "" && fs.NArg() > 0 {
			query = strings.Join(fs.Args(), " ")
		}
		caps, err := app.Index.SearchSessions(ctx, query, space, limit)
		if err != nil {
			return err
		}
		return printJSON(map[string]any{"count": len(caps), "sessions": caps})
	case "show", "get":
		if fs.NArg() == 0 {
			return errors.New("usage: nektar-memory sessions show [flags] <session-id>")
		}
		cap, err := app.Index.GetSessionCapsule(ctx, fs.Arg(0))
		if err != nil {
			return err
		}
		return printJSON(cap)
	case "promote":
		if fs.NArg() == 0 {
			return errors.New("usage: nektar-memory sessions promote [-space <space>] [-path <rel.md>] <session-id>")
		}
		res, err := app.PromoteSessionToNote(ctx, "cli", fs.Arg(0), space, targetPath)
		if err != nil {
			return err
		}
		return printJSON(res)
	case "forget", "delete", "rm":
		if fs.NArg() == 0 {
			return errors.New("usage: nektar-memory sessions forget <session-id>")
		}
		if err := app.Index.DeleteSessionCapsule(ctx, fs.Arg(0)); err != nil {
			return err
		}
		return printJSON(map[string]any{"ok": true, "sessionId": fs.Arg(0)})
	default:
		return fmt.Errorf("unknown sessions subcommand %q (want list|search|show|promote|forget)", sub)
	}
}

// cmdAsk runs a fast combined search across saved Markdown notes, 1-hop [[wikilink]] neighbors,
// and auto-captured coding-session capsules in a single developer-friendly command.
func cmdAsk(args []string) error {
	var g globalFlags
	var r service.CLIRecallRequest
	r.IncludeGraph, r.IncludeSessions = true, true
	fs := flag.NewFlagSet("ask", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&r.Space, "space", "", "Optional Space filter")
	fs.StringVar(&r.Domain, "domain", "", "Optional fragment domain filter")
	fs.StringVar(&r.Since, "since", "", "Lower time bound (7d, 24h, ISO date, or Unix sec)")
	fs.StringVar(&r.Until, "until", "", "Upper time bound")
	fs.StringVar(&r.ViewAs, "as", "", "Simulate viewer (owner|claude|cursor|hermes|untrusted|keyring:<root>)")
	fs.IntVar(&r.Limit, "limit", 10, "Max results")
	fs.BoolVar(&r.Explain, "explain", false, "Include per-arm RRF signal scores and secret-free suppression counts")
	fs.BoolVar(&r.IncludeDiscarded, "include-discarded", false, "Also inspect Flight-Recorder discarded dead-ends")
	if err := fs.Parse(args); err != nil {
		return err
	}
	r.Query = strings.TrimSpace(strings.Join(fs.Args(), " "))
	if r.Query == "" && r.ViewAs == "" {
		return errors.New("usage: nektar-memory ask [flags] <question or keywords>")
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

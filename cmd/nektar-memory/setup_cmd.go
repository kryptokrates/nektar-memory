package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mattn/go-isatty"

	"github.com/kryptokrates/nektar-memory/internal/dock"
)

func probeDaemonHealth(ctx context.Context, baseURL string, timeout time.Duration) bool {
	pCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	hc := &http.Client{Timeout: timeout}
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/v1/health", nil)
	if err != nil {
		return false
	}
	resp, err := hc.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func spawnMemoryDaemonBackground(g globalFlags) (int, error) {
	exe, err := os.Executable()
	if err != nil || strings.TrimSpace(exe) == "" {
		return 0, errors.New("could not resolve nektar-memory executable path")
	}
	dataDir := resolveDefaultDataDir(g)
	if dataDir != "" {
		_ = os.MkdirAll(dataDir, 0o700)
	}
	args := []string{"serve", "-addr", g.listenAddr()}
	if strings.TrimSpace(g.dataDir) != "" {
		args = append(args, "-data-dir", g.dataDir)
	}
	if g.testnet {
		args = append(args, "-testnet")
	}
	if g.memoryNet {
		args = append(args, "-memory-net")
	}
	if strings.TrimSpace(g.walletMode) != "" {
		args = append(args, "-wallet", g.walletMode)
	}
	if strings.TrimSpace(g.judgeURL) != "" {
		args = append(args, "-judge-url", g.judgeURL)
	}
	cmd := exec.CommandContext(context.Background(), exe, args...) //nolint:gosec // self-reexec of current binary
	detachMemoryDaemonCmd(cmd)
	if dataDir != "" {
		if logF, lErr := os.OpenFile(filepath.Join(dataDir, "daemon.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); lErr == nil {
			cmd.Stdout = logF
			cmd.Stderr = logF
			defer func() { _ = logF.Close() }()
		}
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	if dataDir != "" {
		_ = os.WriteFile(filepath.Join(dataDir, "daemon.pid"), []byte(strconv.Itoa(pid)+"\n"), 0o600)
	}
	return pid, nil
}

func ensureMemoryDaemonRunning(ctx context.Context, g globalFlags) (baseURL string, started bool, pid int, err error) {
	baseURL = "http://" + g.listenAddr()
	if probeDaemonHealth(ctx, baseURL, 150*time.Millisecond) {
		return baseURL, false, 0, nil
	}
	pid, err = spawnMemoryDaemonBackground(g)
	if err != nil {
		return baseURL, false, 0, err
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if probeDaemonHealth(ctx, baseURL, 150*time.Millisecond) {
			return baseURL, true, pid, nil
		}
		time.Sleep(80 * time.Millisecond)
	}
	return baseURL, true, pid, nil
}

func cmdUp(args []string) error {
	var g globalFlags
	var foreground, asJSON bool
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.BoolVar(&foreground, "foreground", false, "Run in foreground instead of detaching")
	fs.BoolVar(&asJSON, "json", false, "Emit JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if foreground {
		return cmdServe(args)
	}
	baseURL, started, pid, err := ensureMemoryDaemonRunning(context.Background(), g)
	if err != nil {
		return err
	}
	payload := map[string]any{
		"ok":      true,
		"url":     baseURL,
		"started": started,
		"pid":     pid,
		"dataDir": resolveDefaultDataDir(g),
	}
	isTTY := isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd())
	if asJSON || !isTTY {
		return printJSON(payload)
	}
	if started {
		fmt.Printf("✓ Background memory service started on %s (pid %d)\n", baseURL, pid)
	} else {
		fmt.Printf("✓ Background memory service already running on %s\n", baseURL)
	}
	return nil
}

func cmdDown(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("down", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	if err := fs.Parse(args); err != nil {
		return err
	}
	dataDir := resolveDefaultDataDir(g)
	pidPath := filepath.Join(dataDir, "daemon.pid")
	raw, err := os.ReadFile(pidPath)
	if err != nil {
		fmt.Println("Background memory service is not running.")
		return nil
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err == nil && pid > 0 {
		if proc, pErr := os.FindProcess(pid); pErr == nil {
			_ = proc.Kill()
		}
	}
	_ = os.Remove(pidPath)
	fmt.Printf("✓ Stopped background memory service (pid %d)\n", pid)
	return nil
}

// cmdSetup is the 1-command, zero-config onboarding entrypoint:
// starts the background memory daemon and wires MCP + automatic work-proof hooks
// for every detected coding agent (Claude Code, Cursor, Codex, OpenBot, Hermes, Gemini, etc.).
func cmdSetup(args []string) error {
	var g globalFlags
	var dryRun, noDaemon, linkObsidian, asJSON bool
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.BoolVar(&dryRun, "dry-run", false, "Preview detected coding agents without modifying files")
	fs.BoolVar(&noDaemon, "no-daemon", false, "Wire hooks and MCP configs without starting the background service")
	fs.BoolVar(&linkObsidian, "link-obsidian", false, "Attach detected Obsidian vaults for live ACTIVE_RULES.md & > [!LOCK] sync")
	fs.BoolVar(&asJSON, "json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx := context.Background()
	baseURL := "http://" + g.listenAddr()
	daemonStarted := false
	daemonRunning := false
	if !dryRun && !noDaemon && !g.memoryNet {
		var err error
		baseURL, daemonStarted, _, err = ensureMemoryDaemonRunning(ctx, g)
		daemonRunning = err == nil && probeDaemonHealth(ctx, baseURL, 250*time.Millisecond)
	}

	home, _ := os.UserHomeDir()
	exe, _ := os.Executable()
	opts := dock.Options{
		Home:    home,
		ExePath: exe,
		LiveURL: baseURL,
		Dry:     dryRun,
	}
	results := dock.Apply(opts, fs.Args())

	obsidianVaults := discoverObsidianVaults()
	var linkedVaults []string
	if linkObsidian && !dryRun && daemonRunning && len(obsidianVaults) > 0 {
		for _, v := range obsidianVaults {
			space := strings.ToLower(strings.TrimSpace(filepath.Base(v)))
			if _, code, vErr := daemonDoJSON(ctx, g, http.MethodPost, "/v1/vaults/attach", map[string]any{
				"path":  v,
				"space": space,
			}); vErr == nil && code == http.StatusOK {
				linkedVaults = append(linkedVaults, v)
			}
		}
	}

	payload := map[string]any{
		"ok":             true,
		"dryRun":         dryRun,
		"daemonUrl":      baseURL,
		"daemonRunning":  daemonRunning,
		"daemonStarted":  daemonStarted,
		"clients":        results,
		"obsidianVaults": obsidianVaults,
		"linkedVaults":   linkedVaults,
	}
	isTTY := isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd())
	if asJSON || !isTTY {
		return printJSON(payload)
	}

	if dryRun {
		fmt.Println("Setup Preview (no files written):")
	} else {
		fmt.Println("✓ Nektar is ready — every important agent task now becomes a verifiable, reusable memory.")
	}
	fmt.Println()
	if !dryRun && !noDaemon {
		if daemonStarted {
			fmt.Printf("  Background service : started on %s (automatic 20s timestamping)\n", baseURL)
		} else if daemonRunning {
			fmt.Printf("  Background service : running on %s\n", baseURL)
		} else {
			fmt.Printf("  Background service : will auto-start on first agent hook\n")
		}
	}
	if len(results) == 0 {
		fmt.Println("  Coding agents      : none auto-detected yet (run 'nektar setup claude cursor codex openbot')")
	} else {
		fmt.Printf("  Connected agents   : %d wired with automatic work-proof hooks & secret guard\n", len(results))
		for _, r := range results {
			state := "ready"
			if r.Error != "" {
				state = "error: " + r.Error
			} else if r.Changed {
				state = "wired"
			}
			extra := ""
			if r.Changed && r.RequiresRestart {
				extra = " — restart app/gateway once to load new plugin"
			}
			fmt.Printf("    • %-16s (%s%s)\n", r.Label, state, extra)
		}
	}
	if len(obsidianVaults) > 0 {
		fmt.Printf("\n  Obsidian vaults    : %d detected\n", len(obsidianVaults))
		for _, v := range obsidianVaults {
			if len(linkedVaults) > 0 {
				fmt.Printf("    • %s  (linked · _nektar/ACTIVE_RULES.md live)\n", v)
			} else {
				fmt.Printf("    • %s  →  nektar setup --link-obsidian\n", v)
			}
		}
	}
	fmt.Println()
	fmt.Println("  Try the 60-second live demo      : nektar demo -open")
	fmt.Println("  Share a secret-safe Proof Card   : nektar share -open")
	return nil
}

func printUsage() {
	fmt.Println(`nektar-memory — Every important agent task automatically becomes a verifiable, reusable memory.

Usage:
  nektar-memory              Show live brain pulse (connected agents, saves, reuse impact)
  nektar-memory <command> [flags]

Everyday Commands:
  setup       Auto-connect Claude Code, Cursor, Codex & OpenBot + start silent background service
  demo        Run the 60-second two-agent live demo (Agent A solves -> Agent B reuses + .proof.html)
  ask         Search verified Library memories & notes (~10 ms; -include-discarded for Flight Recorder)
  remember    Save a private note manually into a Space
  undo        Cancel a recent auto-saved memory inside the 5-minute pre-anchor window (-list)
  share       Preview "Shared vs. Private" (auto-scrubs secrets) & save self-verifying .proof.html
  adopt       Verify a .proof.html or .zip offline & adopt the solution for your own agents
  verify      Verify any .proof.html, .zip archive, .md file, or receipt offline
  status      Show connected agents, saved memories & automatic work logs

Run 'nektar-memory help --all' for background daemon, Git sync, Secret Doors & advanced commands.`)
}

func printUsageAll() {
	printUsage()
	fmt.Println(`
Advanced & Plumbing Commands:
  recent         Show recent automatic agent work logs, quality tiers & 1-line share commands
  up | down      Start or stop the background local service (127.0.0.1:18422)
  serve          Run the local HTTP & MCP server in the foreground
  recall         Targeted Space/branch/time-travel search (-at commit, -graph, -sessions)
  sessions       Inspect or manage captured coding-session logs: list | search | show | promote | forget
  sync | watch   Sync or watch a Markdown/Obsidian folder with > [!LOCK] vault encryption
  brain          Structured Markdown brains: init | check | consolidate | boot | paste | handoff | sign-handoff | install-push-guard
  doors          Encrypted Secret Doors: harvest | add | unlock | otp | verify | status | enroll-device | revoke-device
  dock           Inspect or target specific AI clients (21 supported clients)
  repo           Git-DAG Spaces: list | log | diff | branch | merge | anchor | export | markdown
  import|ingest  Import ChatGPT/Claude/DeepSeek .zip exports or ingest local folders
  ground|unseal  Issue signed grounding receipts or operator-unseal [!LOCKED] blocks
  ilang | judge  Offline iLang validator & optional Nektar safety rule engine bridge
  remote-install Install git-remote-nektar for encrypted nektar:// Git remotes
  wallet         Optional self-funding & signing identity details (not needed for default usage)
  version        Print version`)
}

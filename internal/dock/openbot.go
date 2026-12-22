package dock

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	_ "github.com/kryptokrates/nektar-core/store" // registers pure-Go modernc.org/sqlite driver
)

func resolveOpenBotDir(home string) string {
	dot := filepath.Join(home, ".openbot")
	if dirExists(dot) {
		return dot
	}
	switch runtime.GOOS {
	case "windows":
		if cand := filepath.Join(resolveAppData(home), "OpenBot"); dirExists(cand) {
			return cand
		}
	case "darwin":
		if cand := filepath.Join(home, "Library", "Application Support", "OpenBot"); dirExists(cand) {
			return cand
		}
	default:
		if cand := filepath.Join(home, ".config", "OpenBot"); dirExists(cand) {
			return cand
		}
	}
	return dot
}

// discoverOpenBotAgentDirs returns sorted paths to per-agent workspace directories under ~/OpenBot/Agents.
func discoverOpenBotAgentDirs(home string) []string {
	root := filepath.Join(home, "OpenBot", "Agents")
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		out = append(out, filepath.Join(root, e.Name()))
	}
	sort.Strings(out)
	return out
}

func openBotSkillTargets(home string) []string {
	targets := []string{
		filepath.Join(home, ".agents", "skills", "nektar-memory", "SKILL.md"),
	}
	if devinDir := filepath.Join(home, ".config", "devin"); dirExists(devinDir) {
		targets = append(targets, filepath.Join(devinDir, "skills", "nektar-memory", "SKILL.md"))
	}
	for _, agentDir := range discoverOpenBotAgentDirs(home) {
		targets = append(targets,
			filepath.Join(agentDir, ".agents", "skills", "nektar-memory", "SKILL.md"),
			filepath.Join(agentDir, ".claude", "skills", "nektar-memory", "SKILL.md"),
		)
	}
	return targets
}

func dockOpenBot(home, exePath, liveURL string, opts Options) ApplyResult {
	skillTargets := openBotSkillTargets(home)
	skillPath := skillTargets[0]
	snippetPath := filepath.Join(home, ".nektar", "openbot-mcp.json")
	files := append([]string(nil), skillTargets...)
	files = append(files, snippetPath)
	res := ApplyResult{Client: "openbot", Label: "OpenBot", Level: "L2", Files: files}

	agentSynced := 0
	agentMCPWired := 0
	for i, dst := range skillTargets {
		sChanged, preserved, sErr := installManagedSkill(dst, opts.Dry, opts.Uninstall)
		if sErr != nil {
			if res.Error == "" {
				res.Error = sErr.Error()
			}
			res.Notes = append(res.Notes, "skill error ("+dst+"): "+sErr.Error())
			continue
		}
		if sChanged {
			res.Changed = true
		}
		if i == 0 {
			if preserved {
				res.Notes = append(res.Notes, "preserved user-edited SKILL.md")
			} else {
				res.Notes = append(res.Notes, "skill -> "+dst)
			}
		} else {
			agentSynced++
		}
	}
	// Wire zero-config per-agent `.mcp.json` and Claude-compatible lifecycle hooks inside every
	// ~/OpenBot/Agents/<name> workspace (without mutating OpenBot's read-only event-sourced openbot.db).
	mcpExe := resolveMCPBridgeCommand(home, exePath, opts.PinExe)
	for _, agentDir := range discoverOpenBotAgentDirs(home) {
		mcpPath := filepath.Join(agentDir, ".mcp.json")
		entry := map[string]any{"command": mcpExe, "args": mcpCommandArgsForClient(opts.EnableMarket, "openbot")}
		if mCh, mErr := MergeOrRemoveJSONEntry(mcpPath, "mcpServers", "nektar", entry, opts.Dry, opts.Uninstall); mErr == nil {
			if mCh {
				res.Changed = true
			}
			res.Files = append(res.Files, mcpPath)
			agentMCPWired++
		}
		hPath := filepath.Join(agentDir, ".claude", "settings.json")
		if hCh, hErr := wireClaudeHooks(hPath, exePath, opts.Dry, opts.Uninstall || opts.DisableHooks); hErr == nil {
			if hCh {
				res.Changed = true
			}
			res.Files = append(res.Files, hPath)
		}
	}
	if agentSynced > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("synced skill to %d OpenBot agent workspace target(s)", agentSynced))
	}
	if agentMCPWired > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("wired zero-config MCP + work-proof hooks in %d OpenBot agent workspace(s)", agentMCPWired))
	}

	if opts.Uninstall {
		if fileExists(snippetPath) {
			res.Changed = true
			if !opts.Dry {
				_ = os.Remove(snippetPath)
			}
		}
		return res
	}

	snippet, _ := json.MarshalIndent(map[string]any{
		"name":      "nektar",
		"transport": "stdio",
		"command":   exePath,
		"args":      mcpCommandArgs(opts.EnableMarket),
		"httpUrl":   strings.TrimRight(liveURL, "/") + "/mcp",
		"skillDir":  filepath.Dir(skillPath),
		"note":      "Import this stdio MCP server in OpenBot Settings -> MCP (zero Bearer token needed; bridges both Immune System and nektar-memory tools).",
	}, "", "  ")
	snippet = append(snippet, '\n')
	if old, err := os.ReadFile(snippetPath); err != nil || !bytes.Equal(old, snippet) { //nolint:gosec // user snippet path
		res.Changed = true
		if !opts.Dry {
			if wErr := writeFileAtomic(snippetPath, snippet, 0o600); wErr != nil {
				res.Error = wErr.Error()
			}
		}
	}

	if hasDB, dbDocked, _, dbIssues := inspectOpenBotMCPState(home); hasDB {
		if dbDocked && len(dbIssues) == 0 {
			res.Notes = append(res.Notes, "OpenBot MCP server active in openbot.db")
		} else if len(dbIssues) > 0 {
			res.Notes = append(res.Notes, dbIssues...)
		} else {
			res.Notes = append(res.Notes, "skill-only (import stdio MCP snippet in OpenBot Settings -> MCP) -> "+snippetPath)
		}
	} else {
		res.Notes = append(res.Notes, "skill-only (import MCP snippet in OpenBot UI) -> "+snippetPath)
	}
	return res
}

type openBotMCPRow struct {
	name        string
	transport   string
	enabled     int
	command     string
	argsJSON    string
	url         string
	headersJSON string
}

// inspectOpenBotMCPState inspects OpenBot's event-sourced SQLite projection strictly read-only
// (?mode=ro) to report whether Nektar MCP is enabled, disabled, or pointing to a stale endpoint.
// Never mutates openbot.db.
func inspectOpenBotMCPState(home string) (hasDB bool, docked bool, configuredExe string, issues []string) {
	dbPath := filepath.Join(resolveOpenBotDir(home), "openbot.db")
	if !fileExists(dbPath) {
		return false, false, "", nil
	}
	dsn := "file:" + filepath.ToSlash(dbPath) + "?mode=ro&_pragma=busy_timeout(500)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return false, false, "", nil
	}
	defer func() { _ = db.Close() }()

	rows, err := db.QueryContext(context.Background(), `
		SELECT name, transport, enabled, command, args_json, url, headers_json
		FROM projection_mcp_servers
		WHERE lower(name) LIKE '%nektar%'
		   OR lower(command) LIKE '%nektar%'
		   OR lower(url) LIKE '%:18420%'
		   OR lower(url) LIKE '%:18422%'
		   OR lower(url) LIKE '%:18430%'
		   OR lower(url) LIKE '%:18432%'
	`)
	if err != nil {
		return true, false, "", nil
	}
	defer func() { _ = rows.Close() }()

	var matched []openBotMCPRow
	for rows.Next() {
		var r openBotMCPRow
		if sErr := rows.Scan(&r.name, &r.transport, &r.enabled, &r.command, &r.argsJSON, &r.url, &r.headersJSON); sErr == nil {
			matched = append(matched, r)
		}
	}
	if rows.Err() != nil || len(matched) == 0 {
		return true, false, "", nil
	}

	var disabledNotes []string
	for _, r := range matched {
		if r.enabled == 0 {
			target := strings.TrimSpace(r.url)
			if target == "" {
				target = strings.TrimSpace(r.command)
			}
			disabledNotes = append(disabledNotes, fmt.Sprintf("OpenBot MCP %q is disabled (%s) — enable and set transport=stdio, command=nektar.exe, args=[\"mcp\"] in OpenBot Settings -> MCP", r.name, target))
			continue
		}
		tr := strings.ToLower(strings.TrimSpace(r.transport))
		switch tr {
		case "stdio":
			docked = true
			configuredExe = strings.TrimSpace(r.command)
			if configuredExe != "" && filepath.IsAbs(configuredExe) && !fileExists(configuredExe) {
				issues = append(issues, fmt.Sprintf("OpenBot MCP %q points to missing binary %s", r.name, configuredExe))
			}
		case "http", "streamable_http", "sse":
			docked = true
			u := strings.TrimSpace(r.url)
			knownPort := strings.Contains(u, ":18420") || strings.Contains(u, ":18422") || strings.Contains(u, ":18430") || strings.Contains(u, ":18432")
			if !knownPort {
				issues = append(issues, fmt.Sprintf("OpenBot HTTP MCP %q points to non-standard URL %s — switch to stdio 'nektar mcp' or http://127.0.0.1:18420/mcp", r.name, u))
			}
			hdr := strings.TrimSpace(r.headersJSON)
			if hdr == "" || hdr == "[]" || hdr == "{}" {
				issues = append(issues, fmt.Sprintf("OpenBot HTTP MCP %q has no Authorization Bearer header (Mainnet requires Bearer token; prefer stdio 'nektar mcp')", r.name))
			}
		default:
			docked = true
		}
	}
	if !docked && len(disabledNotes) > 0 {
		issues = append(issues, disabledNotes...)
	}
	return true, docked, configuredExe, issues
}

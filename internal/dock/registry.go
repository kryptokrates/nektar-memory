package dock

import (
	"path/filepath"
	"runtime"
)

// TargetSpec declaratively describes one AI client supported by Nektar's docking engine.
type TargetSpec struct {
	ID              string
	Label           string
	Tier            string // L0 | L1 | L2 | L3
	TierLabel       string
	Summary         string
	Kind            string // json | continue | codex | hermes | openclaw | goose | openbot | openai | open-webui | postman
	Path            string
	RootKey         string // mcpServers | servers | context_servers | mcp
	Mode            string // stdio | vscode | opencode | http | gemini
	OneClick        bool
	RequiresRestart bool
	UniversalSkill  bool
	Note            string
}

// AllTargets returns the single declarative registry of all 21 supported AI clients.
func AllTargets(home string) []TargetSpec {
	appData := resolveAppData(home)
	claudeDesktop := filepath.Join(home, ".config", "Claude", "claude_desktop_config.json")
	devinMCP := filepath.Join(home, ".config", "devin", "mcp_config.json")
	vscodeMCP := filepath.Join(home, ".config", "Code", "User", "mcp.json")
	zedSettings := filepath.Join(home, ".config", "zed", "settings.json")
	rooMCP := filepath.Join(home, ".config", "Code", "User", "globalStorage", "rooveterinaryinc.roo-cline", "settings", "mcp_settings.json")
	switch runtime.GOOS {
	case "darwin":
		claudeDesktop = filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
		vscodeMCP = filepath.Join(home, "Library", "Application Support", "Code", "User", "mcp.json")
		rooMCP = filepath.Join(home, "Library", "Application Support", "Code", "User", "globalStorage", "rooveterinaryinc.roo-cline", "settings", "mcp_settings.json")
	case "windows":
		claudeDesktop = filepath.Join(appData, "Claude", "claude_desktop_config.json")
		devinMCP = filepath.Join(appData, "devin", "mcp_config.json")
		vscodeMCP = filepath.Join(appData, "Code", "User", "mcp.json")
		zedSettings = filepath.Join(appData, "Zed", "settings.json")
		rooMCP = filepath.Join(appData, "Code", "User", "globalStorage", "rooveterinaryinc.roo-cline", "settings", "mcp_settings.json")
	}
	clineMCP := resolveClinePath(home, appData)
	agyCfg := filepath.Join(resolveAntigravityDir(home), "mcp_config.json")
	hermesCfg := filepath.Join(resolveHermesDir(home), "config.yaml")
	gooseCfg := filepath.Join(resolveGooseDir(home), "config.yaml")
	ocCfg := filepath.Join(home, ".openclaw", "openclaw.json")

	return []TargetSpec{
		{ID: "claude", Label: "Claude Code", Tier: "L3", TierLabel: "MCP + Hooks + Skill", Summary: "Adds Nektar MCP tools, auto-recall hooks, Stop receipt verifier, and SKILL.md (deduplicates if Claude plugin is installed).", Kind: "json", Path: filepath.Join(home, ".claude.json"), RootKey: "mcpServers", Mode: "stdio", OneClick: true},
		{ID: "claude-desktop", Label: "Claude Desktop", Tier: "L1", TierLabel: "MCP Tools (.mcpb / JSON)", Summary: "Gives Claude Desktop encrypted memory, recall, and verifiable receipts (or install nektar.mcpb in 1 click).", Kind: "json", Path: claudeDesktop, RootKey: "mcpServers", Mode: "stdio", OneClick: true, RequiresRestart: true},
		{ID: "devin", Label: "Devin", Tier: "L2", TierLabel: "MCP + Hooks + Skill", Summary: "Connects Devin Desktop & CLI via Nektar's 1-tool stdio MCP bridge, hooks.v1.json PreToolUse guardrails, and SKILL.md.", Kind: "json", Path: devinMCP, RootKey: "mcpServers", Mode: "stdio", OneClick: true, RequiresRestart: true, UniversalSkill: true},
		{ID: "cursor", Label: "Cursor", Tier: "L3", TierLabel: "MCP + Full Hooks + Rule", Summary: "Wires Nektar MCP server, automatic work-proof hooks (sessionStart, beforeSubmitPrompt, preToolUse, postToolUse, preCompact, stop), and alwaysApply rule into Cursor.", Kind: "json", Path: filepath.Join(home, ".cursor", "mcp.json"), RootKey: "mcpServers", Mode: "stdio", OneClick: true, RequiresRestart: true, UniversalSkill: true},
		{ID: "vscode", Label: "VS Code", Tier: "L1", TierLabel: "MCP Tools", Summary: "Connects VS Code Copilot/MCP via nektar stdio bridge (auto-discovers live daemon).", Kind: "json", Path: vscodeMCP, RootKey: "servers", Mode: "vscode", OneClick: true, RequiresRestart: true},
		{ID: "windsurf", Label: "Windsurf", Tier: "L1", TierLabel: "MCP Tools", Summary: "Adds Nektar MCP tools to Windsurf.", Kind: "json", Path: filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"), RootKey: "mcpServers", Mode: "stdio", OneClick: true, RequiresRestart: true, UniversalSkill: true},
		{ID: "zed", Label: "Zed", Tier: "L1", TierLabel: "MCP Context Server", Summary: "Adds Nektar as a Zed context server.", Kind: "json", Path: zedSettings, RootKey: "context_servers", Mode: "stdio", OneClick: true, RequiresRestart: true},
		{ID: "cline", Label: "Cline", Tier: "L1", TierLabel: "MCP Tools", Summary: "Adds Nektar MCP server to Cline.", Kind: "json", Path: clineMCP, RootKey: "mcpServers", Mode: "stdio", OneClick: true, RequiresRestart: true, UniversalSkill: true},
		{ID: "roo-code", Label: "Roo Code", Tier: "L1", TierLabel: "MCP Tools", Summary: "Adds Nektar MCP server and SEP-1865 MCP Apps to Roo Code.", Kind: "json", Path: rooMCP, RootKey: "mcpServers", Mode: "stdio", OneClick: true, RequiresRestart: true},
		{ID: "opencode", Label: "OpenCode", Tier: "L1", TierLabel: "MCP Tools", Summary: "Connects OpenCode via nektar stdio bridge (auto-discovers live daemon).", Kind: "json", Path: filepath.Join(home, ".config", "opencode", "opencode.json"), RootKey: "mcp", Mode: "opencode", OneClick: true, UniversalSkill: true},
		{ID: "gemini", Label: "Gemini CLI", Tier: "L2", TierLabel: "MCP + Hooks + Skill", Summary: "Connects Gemini CLI via nektar stdio bridge with SessionStart/AfterAgent hooks (or `gemini extensions install`).", Kind: "json", Path: filepath.Join(home, ".gemini", "settings.json"), RootKey: "mcpServers", Mode: "stdio", OneClick: true, UniversalSkill: true},
		{ID: "antigravity", Label: "Antigravity", Tier: "L2", TierLabel: "MCP + Skill", Summary: "Wires Nektar stdio MCP server and installs nektar-memory SKILL.md into Antigravity.", Kind: "json", Path: agyCfg, RootKey: "mcpServers", Mode: "stdio", OneClick: true, RequiresRestart: true, UniversalSkill: true},
		{ID: "copilot", Label: "GitHub Copilot CLI", Tier: "L1", TierLabel: "MCP + Skill", Summary: "Adds Nektar stdio MCP server to ~/.copilot/mcp-config.json and installs SKILL.md.", Kind: "json", Path: filepath.Join(home, ".copilot", "mcp-config.json"), RootKey: "mcpServers", Mode: "stdio", OneClick: true, UniversalSkill: true},
		{ID: "continue", Label: "Continue", Tier: "L1", TierLabel: "MCP Tools (YAML v1)", Summary: "Adds Nektar stdio MCP server in Continue v1 YAML format (.continue/mcpServers/nektar.yaml).", Kind: "continue", Path: filepath.Join(home, ".continue", "mcpServers", "nektar.yaml"), OneClick: true, RequiresRestart: true},
		{ID: "codex", Label: "Codex CLI", Tier: "L2", TierLabel: "MCP + Hooks + Skill", Summary: "Adds Nektar MCP server, native .codex/hooks.json (SessionStart + UserPromptSubmit), notify receipt check, and SKILL.md.", Kind: "codex", Path: filepath.Join(home, ".codex", "config.toml"), OneClick: true, UniversalSkill: true},
		{ID: "hermes", Label: "Hermes Agent", Tier: "L3", TierLabel: "MCP + Native Shell Hooks + Skill", Summary: "Connects Hermes Agent directly to Nektar via mcp_servers.nektar, native config.yaml shell hooks (pre_tool_call, pre_llm_call, post_tool_call, on_session_end), and SKILL.md.", Kind: "hermes", Path: hermesCfg, OneClick: true},
		{ID: "openclaw", Label: "OpenClaw", Tier: "L2", TierLabel: "MCP + Skill (or Native Slot)", Summary: "Wires conflict-free mcp.servers.nektar + SKILL.md in openclaw.json (pass --native-slot for exclusive plugins.slots.memory).", Kind: "openclaw", Path: ocCfg, OneClick: true, RequiresRestart: true},
		{ID: "goose", Label: "Goose", Tier: "L1", TierLabel: "MCP Extension", Summary: "Adds Nektar as a stdio MCP extension in Goose config.yaml via comment-preserving YAML AST.", Kind: "goose", Path: gooseCfg, OneClick: true, RequiresRestart: true},
		{ID: "openbot", Label: "OpenBot", Tier: "L2", TierLabel: "Per-Agent MCP + Hooks + Skill", Summary: "Wires nektar-memory skills, per-agent .mcp.json, and automatic work-proof hooks across ~/OpenBot/Agents/* workspaces.", Kind: "openbot", Path: filepath.Join(home, ".nektar", "openbot-mcp.json"), OneClick: true, RequiresRestart: true},
		{ID: "openai", Label: "OpenAI SDK / Responses", Tier: "L1", TierLabel: "MCP Tools (Agents SDK)", Summary: "Writes NEKTAR_MCP_URL env and OpenAI Agents SDK MCP config.", Kind: "openai", Path: filepath.Join(home, ".nektar", "openai.env"), OneClick: true},
		{ID: "open-webui", Label: "Open WebUI", Tier: "L2", TierLabel: "Admin UI · Streamable HTTP", Summary: "Configure via Open WebUI Admin Settings -> External Tools -> Add MCP (Streamable HTTP).", Kind: "open-webui", Path: filepath.Join(home, ".nektar", "open-webui-mcp.json"), OneClick: false, Note: "http://127.0.0.1:18420/mcp"},
		{ID: "postman", Label: "Postman", Tier: "L1", TierLabel: "UI Import · MCP Client", Summary: "Import Nektar MCP snippet via Postman New -> MCP (generates ~/.nektar/postman-mcp.json).", Kind: "postman", Path: filepath.Join(home, ".nektar", "postman-mcp.json"), OneClick: false, Note: "nektar dock postman"},
	}
}

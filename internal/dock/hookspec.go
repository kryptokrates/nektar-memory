package dock

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/speakeasy-api/agenthooks"

	"github.com/kryptokrates/nektar-core/sysutil"
)

// DockClientForProvider maps an agenthooks.Provider back to Nektar's canonical dock client ID.
func DockClientForProvider(p agenthooks.Provider) string {
	switch p {
	case agenthooks.ProviderClaudeCode:
		return "claude"
	case agenthooks.ProviderCursor:
		return "cursor"
	case agenthooks.ProviderCodex:
		return "codex"
	case agenthooks.ProviderGemini:
		return "gemini"
	case agenthooks.ProviderOpenCode:
		return "opencode"
	case agenthooks.ProviderKimi:
		return "kimi"
	case agenthooks.ProviderOpenClaw:
		return "openclaw"
	case agenthooks.ProviderAntigravity:
		return "antigravity"
	case agenthooks.ProviderCopilotCLI:
		return "copilot"
	case agenthooks.ProviderVSCodeCopilot:
		return "vscode"
	default:
		return strings.ToLower(strings.TrimSpace(string(p)))
	}
}

// FormatHookRunCommand returns the canonical CLI command string invoking Nektar's unified Tier-1 hook runner.
func FormatHookRunCommand(exePath string, provider agenthooks.Provider) string {
	exe := strings.TrimSpace(exePath)
	if exe == "" || exe == "nektar-memory" {
		return "nektar-memory hook run --provider=" + string(provider)
	}
	if exe == "nektar" {
		return "nektar hook run --provider=" + string(provider)
	}
	return quoteHookCommand(exe, "hook run --provider="+string(provider))
}

func claudeHookEntriesForExe(exePath string) map[string]hookEventEntry {
	cmd := FormatHookRunCommand(exePath, agenthooks.ProviderClaudeCode)
	return map[string]hookEventEntry{
		"SessionStart":     {cmd: cmd, nested: true},
		"UserPromptSubmit": {cmd: cmd, nested: true},
		"PreToolUse":       {cmd: cmd, nested: true},
		"PostToolUse":      {cmd: cmd, nested: true},
		"PreCompact":       {cmd: cmd, nested: true},
		"Stop":             {cmd: cmd, nested: true},
	}
}

func cursorHookEntriesForExe(exePath string) map[string]hookEventEntry {
	cmd := FormatHookRunCommand(exePath, agenthooks.ProviderCursor)
	return map[string]hookEventEntry{
		"sessionStart":       {cmd: cmd},
		"beforeSubmitPrompt": {cmd: cmd},
		"preToolUse":         {cmd: cmd},
		"postToolUse":        {cmd: cmd},
		"preCompact":         {cmd: cmd},
		"stop":               {cmd: cmd},
	}
}

func codexHookEntriesForExe(exePath string) map[string]hookEventEntry {
	cmd := FormatHookRunCommand(exePath, agenthooks.ProviderCodex)
	asyncCmd := cmd + " --async"
	return map[string]hookEventEntry{
		"SessionStart":     {cmd: cmd, nested: true, timeout: 5},
		"UserPromptSubmit": {cmd: cmd, nested: true, timeout: 5},
		"PreToolUse":       {cmd: cmd, nested: true, timeout: 5},
		"PostToolUse":      {cmd: asyncCmd, nested: true, timeout: 10},
		"PreCompact":       {cmd: asyncCmd, nested: true, timeout: 10},
		"Stop":             {cmd: cmd, nested: true, timeout: 10},
	}
}

var codexHookEventLabels = map[string]string{
	"SessionStart":     "session_start",
	"UserPromptSubmit": "user_prompt_submit",
	"PreToolUse":       "pre_tool_use",
	"PostToolUse":      "post_tool_use",
	"PreCompact":       "pre_compact",
	"Stop":             "stop",
}

func antigravityHookHandlerForExe(exePath string) map[string]any {
	base := FormatHookRunCommand(exePath, agenthooks.ProviderAntigravity)
	cmdEntry := func(event string, timeout int) map[string]any {
		return map[string]any{
			"type":    "command",
			"command": base + " --event=" + event,
			"timeout": timeout,
		}
	}
	return map[string]any{
		"enabled":      true,
		"SessionStart": []map[string]any{cmdEntry("SessionStart", 5)},
		"PreToolUse": []map[string]any{{
			"matcher": "*",
			"hooks":   []map[string]any{cmdEntry("PreToolUse", 5)},
		}},
		"PostToolUse": []map[string]any{{
			"matcher": "*",
			"hooks":   []map[string]any{cmdEntry("PostToolUse", 10)},
		}},
		"Stop": []map[string]any{cmdEntry("Stop", 10)},
	}
}

func geminiHookEntriesForExe(exePath string) map[string]hookEventEntry {
	cmd := FormatHookRunCommand(exePath, agenthooks.ProviderGemini)
	return map[string]hookEventEntry{
		"SessionStart": {cmd: cmd, nested: true},
		"BeforeAgent":  {cmd: cmd, nested: true},
		"BeforeTool":   {cmd: cmd, nested: true},
		"AfterTool":    {cmd: cmd, nested: true},
		"PreCompress":  {cmd: cmd, nested: true},
		"AfterAgent":   {cmd: cmd, nested: true},
	}
}

func applyGeminiExtras(settingsPath, exePath string, opts Options, res *ApplyResult) {
	if hChanged, hErr := wireGeminiHooks(settingsPath, exePath, opts.Dry, opts.Uninstall || opts.DisableHooks); hErr != nil {
		res.Notes = append(res.Notes, "hooks error: "+hErr.Error())
	} else if hChanged {
		res.Changed = true
		res.Notes = append(res.Notes, "hooks (SessionStart/AfterAgent) -> "+settingsPath)
	}
}

func devinHooksEnabled(cfgPath string) bool {
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(cfgPath), "hooks.v1.json")) //nolint:gosec // user Devin hooks.v1.json
	if err != nil {
		return false
	}
	low := strings.ToLower(string(raw))
	return strings.Contains(low, "nektar") && (strings.Contains(low, "hook") || strings.Contains(low, "gate"))
}

func wireDevinHooks(hooksPath, exePath string, dry, uninstall bool) (bool, error) {
	root := make(map[string]any)
	raw, err := os.ReadFile(hooksPath) //nolint:gosec // user Devin hooks.v1.json
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	if err == nil && len(bytes.TrimSpace(raw)) > 0 {
		if jErr := json.Unmarshal(sysutil.StripJSONC(raw), &root); jErr != nil {
			return false, jErr
		}
	} else if uninstall {
		return false, nil
	}
	existing, _ := root["PreToolUse"].([]any)
	var kept []any
	for _, it := range existing {
		if !isNektarHookItem(it, true) {
			kept = append(kept, it)
		}
	}
	if uninstall {
		return finishDevinHooksUninstall(hooksPath, raw, root, kept, dry)
	}
	cmd := quoteHookCommand(exePath, "hook --client devin")
	if !isUnifiedNektarHookExe(exePath) {
		cmd = FormatHookRunCommand(exePath, agenthooks.ProviderClaudeCode)
	}
	entry := map[string]any{
		"matcher": ".*",
		"hooks":   []map[string]any{{"type": "command", "command": cmd}},
	}
	root["PreToolUse"] = append([]any{entry}, kept...)
	return writeJSONIfChanged(hooksPath, raw, root, dry)
}

func finishDevinHooksUninstall(hooksPath string, raw []byte, root map[string]any, kept []any, dry bool) (bool, error) {
	if len(kept) == 0 {
		delete(root, "PreToolUse")
	} else {
		root["PreToolUse"] = kept
	}
	if len(root) > 0 {
		return writeJSONIfChanged(hooksPath, raw, root, dry)
	}
	if dry {
		return len(raw) > 0, nil
	}
	if !fileExists(hooksPath) {
		return false, nil
	}
	return true, os.Remove(hooksPath)
}

func applyDevinExtras(home, cfgPath, exePath string, opts Options, res *ApplyResult) {
	hooksPath := filepath.Join(filepath.Dir(cfgPath), "hooks.v1.json")
	if hChanged, hErr := wireDevinHooks(hooksPath, exePath, opts.Dry, opts.Uninstall || opts.DisableHooks); hErr != nil {
		res.Notes = append(res.Notes, "hooks error: "+hErr.Error())
	} else if hChanged {
		res.Changed = true
		res.Files = append(res.Files, hooksPath)
		res.Notes = append(res.Notes, "hooks (PreToolUse) -> "+hooksPath)
	}
	devinSkill := filepath.Join(home, ".config", "devin", "skills", "nektar-memory", "SKILL.md")
	if sChanged, sErr := installEmbeddedSkill(devinSkill, opts.Dry, opts.Uninstall); sErr == nil && sChanged {
		res.Changed = true
		res.Files = append(res.Files, devinSkill)
		res.Notes = append(res.Notes, "skill -> "+devinSkill)
	}
}

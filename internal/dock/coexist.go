package dock

import (
	"os"
	"path/filepath"
	"strings"
)

// ApplyProjectMemory writes (or removes) portable, team-shareable `nektar-memory` docking files
// inside projectDir WITHOUT clobbering any existing `nektar` (Rules) MCP entry:
//   - <projectDir>/.mcp.json (under mcpServers["nektar-memory"], command "nektar-memory")
//   - <projectDir>/.agents/skills/nektar-memory/SKILL.md (universal agentskills.io skill)
//   - <projectDir>/.cursor/rules/nektar-memory.mdc
func ApplyProjectMemory(projectDir string, opts Options) ApplyResult {
	dir := strings.TrimSpace(projectDir)
	if dir == "" {
		var err error
		dir, err = os.Getwd()
		if err != nil {
			return ApplyResult{Client: "project", Label: "Project Repo", Level: "L2", Error: err.Error()}
		}
	}
	cmd := "nektar-memory"
	if opts.PinExe && strings.TrimSpace(opts.ExePath) != "" {
		cmd = resolveMCPBridgeCommand(opts.Home, strings.TrimSpace(opts.ExePath), opts.PinExe)
	}
	mcpPath := filepath.Join(dir, ".mcp.json")
	skillPath := filepath.Join(dir, ".agents", "skills", "nektar-memory", "SKILL.md")
	cursorRule := filepath.Join(dir, ".cursor", "rules", "nektar-memory.mdc")

	res := ApplyResult{
		Client: "project",
		Label:  "Project (" + filepath.Base(dir) + ")",
		Level:  "L2",
		Files:  []string{mcpPath, skillPath, cursorRule},
	}

	entry := map[string]any{"command": cmd, "args": []string{"mcp"}}
	mChanged, mErr := MergeOrRemoveJSONEntry(mcpPath, "mcpServers", "nektar-memory", entry, opts.Dry, opts.Uninstall)
	if mErr != nil {
		res.Error = mErr.Error()
		res.Notes = append(res.Notes, ".mcp.json error: "+mErr.Error())
		return res
	}
	if mChanged {
		res.Changed = true
		res.Notes = append(res.Notes, ".mcp.json (nektar-memory) -> "+mcpPath)
	}
	if opts.Uninstall && !opts.Dry {
		removeEmptyMCPJSON(mcpPath)
	}

	if sChanged, preserved, sErr := installManagedSkill(skillPath, opts.Dry, opts.Uninstall); sErr != nil {
		res.Error = sErr.Error()
		return res
	} else if sChanged {
		res.Changed = true
		res.Notes = append(res.Notes, "SKILL.md -> "+skillPath)
	} else if preserved {
		res.Notes = append(res.Notes, "preserved user-edited "+skillPath)
	}

	if rChanged, preserved, rErr := installManagedCursorRule(cursorRule, opts.Dry, opts.Uninstall); rErr != nil {
		res.Error = rErr.Error()
		return res
	} else if rChanged {
		res.Changed = true
		res.Notes = append(res.Notes, "Cursor rule -> "+cursorRule)
	} else if preserved {
		res.Notes = append(res.Notes, "preserved user-edited "+cursorRule)
	}
	return res
}

func removeEmptyMCPJSON(p string) {
	raw, err := os.ReadFile(p) //nolint:gosec // project .mcp.json path
	if err != nil {
		return
	}
	trimmed := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(string(raw), "\n", ""), " ", ""))
	if trimmed == `{}` || trimmed == `{"mcpServers":{}}` {
		_ = os.Remove(p)
	}
}

package dock

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDockPreservesPulsarAndInfinitarySiblingHooksRoundTrip(t *testing.T) {
	home := t.TempDir()
	mustWrite := func(rel, content string) {
		p := filepath.Join(home, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite(".claude.json", `{"mcpServers":{"pulsar":{"command":"pulsar","args":["mcp"]}}}`)
	mustWrite(".claude/settings.json", `{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit",
        "hooks": [
          {"type": "command", "command": "pulsar hook pre-tool-use"},
          {"type": "command", "command": "infinitary-gate check"}
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {"type": "command", "command": "pulsar hook post-tool-use"}
        ]
      }
    ]
  }
}`)
	mustWrite(".cursor/mcp.json", `{"mcpServers":{"pulsar":{"command":"pulsar","args":["mcp"]}}}`)
	mustWrite(".cursor/hooks.json", `{"version":1,"hooks":{"preToolUse":[{"command":"pulsar hook cursor-pre"}],"stop":[{"command":"infinitary-cursor-stop"}]}}`)
	mustWrite(".codex/config.toml", "model = \"o4-mini\"\n\n[mcp_servers.pulsar]\ncommand = \"pulsar\"\nargs = [\"mcp\"]\n")
	mustWrite(".codex/hooks.json", `{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"pulsar hook codex-pre"}]}]}}`)
	mustWrite(".gemini/config/mcp_config.json", `{"mcpServers":{"pulsar":{"command":"pulsar","args":["mcp"]}}}`)
	mustWrite(".gemini/config/hooks.json", `{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"infinitary-agy-gate"}]}]}}`)

	opts := Options{
		Home:    home,
		ExePath: "/usr/local/bin/nektar",
		LiveURL: "http://127.0.0.1:18422",
		Token:   "tok-coexist",
	}
	targets := []string{"claude", "cursor", "codex", "antigravity"}

	res := Apply(opts, targets)
	if len(res) != 4 {
		t.Fatalf("expected 4 results, got %d: %+v", len(res), res)
	}
	for _, r := range res {
		if r.Error != "" || !r.Changed {
			t.Fatalf("expected clean Changed=true dock for %s, got %+v", r.Client, r)
		}
	}

	assertContainsAll := func(phase, rel string, wants ...string) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(home, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("%s: read %s: %v", phase, rel, err)
		}
		txt := string(raw)
		for _, w := range wants {
			if !strings.Contains(txt, w) {
				t.Fatalf("%s: %s missing %q:\n%s", phase, rel, w, txt)
			}
		}
	}

	// Both Nektar AND sibling Pulsar/Infinitary hooks & MCP servers must coexist after docking.
	assertContainsAll("after-dock", ".claude.json", `"pulsar"`, `"nektar"`)
	assertContainsAll("after-dock", ".claude/settings.json", "pulsar hook pre-tool-use", "infinitary-gate check", "pulsar hook post-tool-use", "hook run --provider=claude-code")
	assertContainsAll("after-dock", ".cursor/mcp.json", `"pulsar"`, `"nektar"`)
	assertContainsAll("after-dock", ".cursor/hooks.json", "pulsar hook cursor-pre", "infinitary-cursor-stop", "hook run --provider=cursor")
	assertContainsAll("after-dock", ".codex/config.toml", "[mcp_servers.pulsar]", "[mcp_servers.nektar")
	assertContainsAll("after-dock", ".codex/hooks.json", "pulsar hook codex-pre", "nektar")
	assertContainsAll("after-dock", ".gemini/config/mcp_config.json", `"pulsar"`, `"nektar"`)
	assertContainsAll("after-dock", ".gemini/config/hooks.json", "infinitary-agy-gate", "nektar")

	// Uninstall must remove Nektar cleanly while leaving all sibling Pulsar & Infinitary entries intact.
	opts.Uninstall = true
	resUn := Apply(opts, targets)
	for _, r := range resUn {
		if r.Error != "" || !r.Changed {
			t.Fatalf("expected clean Changed=true uninstall for %s, got %+v", r.Client, r)
		}
	}

	for _, st := range DetectAll(home) {
		if (st.ID == "claude" || st.ID == "cursor" || st.ID == "codex" || st.ID == "antigravity") && st.Docked {
			t.Fatalf("expected %s Docked=false after uninstall, got %+v", st.ID, st)
		}
	}

	assertContainsAll("after-uninstall", ".claude.json", `"pulsar"`)
	assertContainsAll("after-uninstall", ".claude/settings.json", "pulsar hook pre-tool-use", "infinitary-gate check", "pulsar hook post-tool-use")
	assertContainsAll("after-uninstall", ".cursor/mcp.json", `"pulsar"`)
	assertContainsAll("after-uninstall", ".cursor/hooks.json", "pulsar hook cursor-pre", "infinitary-cursor-stop")
	assertContainsAll("after-uninstall", ".codex/config.toml", "[mcp_servers.pulsar]")
	assertContainsAll("after-uninstall", ".codex/hooks.json", "pulsar hook codex-pre")
	assertContainsAll("after-uninstall", ".gemini/config/mcp_config.json", `"pulsar"`)
	assertContainsAll("after-uninstall", ".gemini/config/hooks.json", "infinitary-agy-gate")
}

func TestDockBackupSnapshotAndRestoreLatest(t *testing.T) {
	home := t.TempDir()
	claudeCfg := filepath.Join(home, ".claude.json")
	origClaude := []byte("{\n  \"mcpServers\": {\n    \"pulsar\": {\n      \"command\": \"pulsar\"\n    }\n  }\n}\n")
	if err := os.WriteFile(claudeCfg, origClaude, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o750); err != nil {
		t.Fatal(err)
	}

	opts := Options{Home: home, ExePath: "/usr/local/bin/nektar"}
	res := Apply(opts, []string{"claude"})
	if len(res) != 1 || !res[0].Changed {
		t.Fatalf("expected claude dock Changed=true, got %+v", res)
	}

	// Idempotent second Apply must not create a duplicate no-op snapshot.
	res2 := Apply(opts, []string{"claude"})
	if len(res2) != 1 || res2[0].Changed {
		t.Fatalf("expected idempotent 2nd Apply Changed=false, got %+v", res2)
	}

	skillPath := filepath.Join(home, ".claude", "skills", "nektar-memory", "SKILL.md")
	if !fileExists(skillPath) {
		t.Fatal("expected SKILL.md to exist after dock")
	}

	restored, err := RestoreLatestDockSnapshot(home)
	if err != nil {
		t.Fatalf("RestoreLatestDockSnapshot: %v", err)
	}
	if len(restored) < 2 {
		t.Fatalf("expected >=2 restored paths, got %v", restored)
	}
	gotClaude, err := os.ReadFile(claudeCfg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotClaude, origClaude) {
		t.Fatalf("expected exact byte-for-byte pre-dock .claude.json after restore:\ngot:  %q\nwant: %q", string(gotClaude), string(origClaude))
	}
	if fileExists(skillPath) {
		t.Fatalf("expected newly created %s to be removed on rollback", skillPath)
	}
}

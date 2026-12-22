package dock

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDockHermesInstallsAndUninstallsNativeMemoryPlugin(t *testing.T) {
	home := t.TempDir()
	hermesDir := filepath.Join(home, ".hermes")
	if err := os.MkdirAll(hermesDir, 0o750); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(hermesDir, "config.yaml")
	initialYAML := "plugins:\n  enabled:\n    - google\n    - nektar\n"
	if err := os.WriteFile(cfgPath, []byte(initialYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	res := dockHermes(home, hermesDir, "/usr/local/bin/nektar-memory", "http://127.0.0.1:18422", Options{
		Home:    home,
		ExePath: "/usr/local/bin/nektar-memory",
		LiveURL: "http://127.0.0.1:18422",
	})
	if res.Error != "" {
		t.Fatalf("dockHermes failed: %s", res.Error)
	}
	if res.Level != "L3" {
		t.Fatalf("expected L3 level when native plugin is installed, got %q", res.Level)
	}

	yamlPath := filepath.Join(hermesDir, "plugins", "nektar-memory", "plugin.yaml")
	pyPath := filepath.Join(hermesDir, "plugins", "nektar-memory", "__init__.py")
	if !fileExists(yamlPath) || !fileExists(pyPath) {
		t.Fatalf("expected plugin.yaml and __init__.py to exist under plugins/nektar-memory")
	}
	pyBytes, err := os.ReadFile(pyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pyBytes), "on_pre_llm_call") ||
		!strings.Contains(string(pyBytes), "on_transform_llm_output") ||
		!strings.Contains(string(pyBytes), "BLOCKQUOTE MEMORY RULE") ||
		!strings.Contains(string(pyBytes), `startswith("proof-")`) ||
		!strings.Contains(string(pyBytes), "*Nektar-Beleg:*") ||
		strings.Contains(string(pyBytes), "🍯 N") ||
		!strings.Contains(string(pyBytes), "/v1/recall") ||
		!strings.Contains(string(pyBytes), "MAX_NOTE_CHARS = 1400") ||
		!strings.Contains(string(pyBytes), `note.get("shard")`) {
		t.Fatalf("expected Option A blockquote memory rule and clean Nektar-Beleg footer in __init__.py")
	}

	cfgAfter, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfgStr := string(cfgAfter)
	if !strings.Contains(cfgStr, "nektar-memory") || !strings.Contains(cfgStr, "- nektar") || !strings.Contains(cfgStr, "- google") {
		t.Fatalf("expected plugins.enabled to preserve google & nektar and add nektar-memory:\n%s", cfgStr)
	}

	// When unified plugins/nektar/plugin.yaml exists, dockHermes excludes duplicate `verify` MCP tool
	// and never leaks ephemeral .test binaries into non-temp Hermes directories.
	if err := os.MkdirAll(filepath.Join(hermesDir, "plugins", "nektar"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hermesDir, "plugins", "nektar", "plugin.yaml"), []byte("name: nektar\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resWithJudge := dockHermes(home, hermesDir, "/usr/local/bin/nektar-memory", "http://127.0.0.1:18422", Options{
		Home:    home,
		ExePath: "/usr/local/bin/nektar-memory",
		LiveURL: "http://127.0.0.1:18422",
	})
	if resWithJudge.Error != "" {
		t.Fatalf("dockHermes with plugins/nektar failed: %s", resWithJudge.Error)
	}
	cfgJudgeBytes, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(cfgJudgeBytes), "exclude:") || !strings.Contains(string(cfgJudgeBytes), "verify") {
		t.Fatalf("expected tools.exclude=[verify] when plugins/nektar is installed:\n%s", string(cfgJudgeBytes))
	}
	if gotExe := sanitizeHermesMemoryExecutable("/opt/hermes", filepath.Join(os.TempDir(), "e2e.test.exe")); strings.Contains(gotExe, ".test") {
		t.Fatalf("expected sanitizeHermesMemoryExecutable to reject .test.exe binary on non-temp dir, got %q", gotExe)
	}
	if isRealUserHome(home) {
		t.Fatalf("expected isRealUserHome(%q) inside t.TempDir() to be false", home)
	}

	// Uninstall must cleanly remove plugins/nektar-memory and remove nektar-memory from plugins.enabled while keeping nektar.
	unRes := dockHermes(home, hermesDir, "/usr/local/bin/nektar-memory", "http://127.0.0.1:18422", Options{
		Home:      home,
		Uninstall: true,
	})
	if unRes.Error != "" {
		t.Fatalf("dockHermes uninstall failed: %s", unRes.Error)
	}
	if dirExists(filepath.Join(hermesDir, "plugins", "nektar-memory")) {
		t.Fatalf("expected plugins/nektar-memory to be removed on uninstall")
	}
	cfgUn, _ := os.ReadFile(cfgPath)
	if strings.Contains(string(cfgUn), "nektar-memory") || !strings.Contains(string(cfgUn), "- nektar") {
		t.Fatalf("expected nektar-memory removed and nektar preserved on uninstall:\n%s", string(cfgUn))
	}
}

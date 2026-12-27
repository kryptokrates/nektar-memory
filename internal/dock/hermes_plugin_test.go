package dock

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDockHermesWiresNativeShellHooksAndRetiresPythonPlugins(t *testing.T) {
	home := t.TempDir()
	hermesDir := filepath.Join(home, ".hermes")
	for _, rel := range []string{
		filepath.Join("plugins", "nektar"),
		filepath.Join("plugins", "nektar-memory"),
		filepath.Join("plugins", "hermes-memory-nektar"),
	} {
		d := filepath.Join(hermesDir, rel)
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "plugin.yaml"), []byte("name: legacy\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(hermesDir, "nektar.json"), []byte(`{"gate_armed":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeBin := filepath.Join(home, "bin", "nektar")
	if err := os.MkdirAll(filepath.Dir(fakeBin), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fakeBin, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(hermesDir, "config.yaml")
	initialYAML := "plugins:\n  enabled:\n    - google\n    - nektar\n    - nektar-memory\nmcp_servers:\n  nektar-memory:\n    command: /old/nektar-memory\n  sibling:\n    command: keep\nhooks:\n  pre_tool_call:\n    - command: /usr/local/bin/user-audit.sh\n      timeout: 15\n"
	if err := os.WriteFile(cfgPath, []byte(initialYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	res := dockHermes(home, hermesDir, fakeBin, "http://127.0.0.1:18422", Options{
		Home:    home,
		ExePath: fakeBin,
		LiveURL: "http://127.0.0.1:18422",
	})
	if res.Error != "" {
		t.Fatalf("dockHermes failed: %s", res.Error)
	}
	if res.Level != "L3" {
		t.Fatalf("expected L3 level when native shell hooks are wired, got %q", res.Level)
	}

	// All 3 legacy Python plugin directories + nektar.json must be retired.
	for _, rel := range []string{
		filepath.Join("plugins", "nektar"),
		filepath.Join("plugins", "nektar-memory"),
		filepath.Join("plugins", "hermes-memory-nektar"),
		"nektar.json",
	} {
		if _, err := os.Stat(filepath.Join(hermesDir, rel)); !os.IsNotExist(err) {
			t.Fatalf("expected retired Hermes artifact %s to be removed", rel)
		}
	}

	cfgAfter, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfgStr := string(cfgAfter)
	wantCmd := filepath.ToSlash(fakeBin) + " hook --client hermes"
	for _, want := range []string{
		"- google",
		"sibling:",
		"nektar:",
		"pre_tool_call:",
		"pre_llm_call:",
		"post_tool_call:",
		"on_session_end:",
		wantCmd,
		"/usr/local/bin/user-audit.sh",
	} {
		if !strings.Contains(cfgStr, want) {
			t.Fatalf("expected Hermes config.yaml to contain %q:\n%s", want, cfgStr)
		}
	}
	for _, unwanted := range []string{"nektar-memory", "- nektar\n", "exclude:"} {
		if strings.Contains(cfgStr, unwanted) {
			t.Fatalf("expected Hermes config.yaml to omit legacy %q:\n%s", unwanted, cfgStr)
		}
	}

	// Verify shell-hooks-allowlist.json pre-approves all 4 events with exact script_mtime_at_approval.
	allowPath := filepath.Join(hermesDir, "shell-hooks-allowlist.json")
	allowRaw, err := os.ReadFile(allowPath)
	if err != nil {
		t.Fatalf("missing shell-hooks-allowlist.json: %v", err)
	}
	var allowDoc struct {
		Approvals []struct {
			Event   string `json:"event"`
			Command string `json:"command"`
			Mtime   string `json:"script_mtime_at_approval"`
		} `json:"approvals"`
	}
	if err := json.Unmarshal(allowRaw, &allowDoc); err != nil {
		t.Fatalf("invalid shell-hooks-allowlist.json: %v", err)
	}
	if len(allowDoc.Approvals) != 4 {
		t.Fatalf("expected 4 allowlisted hook events, got %d: %s", len(allowDoc.Approvals), string(allowRaw))
	}
	for _, ap := range allowDoc.Approvals {
		if ap.Command != wantCmd || ap.Mtime == "" {
			t.Fatalf("unexpected allowlist entry %+v (want command=%q and non-empty mtime)", ap, wantCmd)
		}
	}

	if gotExe := sanitizeHermesMemoryExecutable("/opt/hermes", filepath.Join(os.TempDir(), "e2e.test.exe")); strings.Contains(gotExe, ".test") {
		t.Fatalf("expected sanitizeHermesMemoryExecutable to reject .test.exe binary on non-temp dir, got %q", gotExe)
	}
	if isRealUserHome(home) {
		t.Fatalf("expected isRealUserHome(%q) inside t.TempDir() to be false", home)
	}

	// Uninstall must cleanly remove mcp_servers.nektar, Nektar's shell hooks, and allowlist entries while preserving user hooks & google plugin.
	unRes := dockHermes(home, hermesDir, fakeBin, "http://127.0.0.1:18422", Options{
		Home:      home,
		Uninstall: true,
	})
	if unRes.Error != "" {
		t.Fatalf("dockHermes uninstall failed: %s", unRes.Error)
	}
	cfgUn, _ := os.ReadFile(cfgPath)
	unStr := string(cfgUn)
	if strings.Contains(unStr, "nektar") {
		t.Fatalf("expected all nektar entries removed from Hermes config.yaml on uninstall:\n%s", unStr)
	}
	for _, keep := range []string{"- google", "sibling:", "/usr/local/bin/user-audit.sh"} {
		if !strings.Contains(unStr, keep) {
			t.Fatalf("expected uninstall to preserve %q:\n%s", keep, unStr)
		}
	}
	if fileExists(allowPath) {
		t.Fatalf("expected empty shell-hooks-allowlist.json to be removed on uninstall")
	}
}

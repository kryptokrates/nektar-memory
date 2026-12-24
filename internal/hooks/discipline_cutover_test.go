package hooks

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDisciplineConfigReadsDaemonFragmentEndpoint(t *testing.T) {
	// Even if a legacy ~/.nektar/discipline.json sits on disk, it MUST be ignored.
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	legacyDir := filepath.Join(fakeHome, ".nektar")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "discipline.json"), []byte(`{"requireVerify":true,"tdd":true,"freezePaths":["legacy"]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var gotAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/glass-wall/discipline" {
			http.NotFound(w, r)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true,
			"discipline": map[string]any{
				"requireVerify": false,
				"tdd":           true,
				"freezePaths":   []string{"internal/hooks"},
			},
		})
	}))
	defer ts.Close()

	t.Setenv("NEKTAR_SERVER_URL", ts.URL)
	t.Setenv("NEKTAR_HTTP_TOKEN", "tok-test-123")
	t.Setenv("NEKTAR_REQUIRE_VERIFY", "")
	t.Setenv("NEKTAR_TDD_MODE", "")

	cfg := LoadDisciplineConfig()
	if gotAuth != "Bearer tok-test-123" {
		t.Fatalf("expected bearer token header, got %q", gotAuth)
	}
	if cfg.RequireVerify || !cfg.TDD || len(cfg.FreezePaths) != 1 || cfg.FreezePaths[0] != "internal/hooks" {
		t.Fatalf("expected daemon fragment config (false, true, [internal/hooks]), got %+v", cfg)
	}

	// Unreachable daemon ignores legacy discipline.json cleanly.
	t.Setenv("NEKTAR_SERVER_URL", "http://127.0.0.1:1")
	empty := LoadDisciplineConfig()
	if empty.RequireVerify || empty.TDD || len(empty.FreezePaths) != 0 {
		t.Fatalf("legacy discipline.json MUST NOT be read as fallback, got %+v", empty)
	}
}

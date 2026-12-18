package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func TestVaultAttachLiveSyncAndReadOnlyRulesMirror(t *testing.T) {
	ctx := context.Background()

	var ruleLimit atomic.Int64
	ruleLimit.Store(500)

	// Mock Robot Judge serving Tier <= 25 schema (and proving maxTier=25 is enforced!).
	mockJudge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/lawbooks":
			_, _ = w.Write([]byte(`{"count":2,"shards":["__sys","finanzen"]}`))
		case "/v1/lawbook/finanzen/schema":
			if r.URL.Query().Get("maxTier") != "25" {
				t.Errorf("expected strict maxTier=25 query, got %q", r.URL.RawQuery)
			}
			sc := map[string]any{
				"shard":          "finanzen",
				"maxTier":        25,
				"rulesRoot":      "abcdef0123456789abcdef0123456789",
				"currentEpoch":   1,
				"factCount":      2,
				"ruleCount":      2,
				"prohibitions":   []string{"forbid_spend(Category)"},
				"requiredInputs": []string{"input_amount(Eur)"},
				"rulesByTier": map[string]any{
					"0":  []string{`forbid_spend(C) :- banned(C).`},
					"25": []string{`can_spend(Amt) :- max_budget(Max), :le(Amt, Max), !forbid_spend("casino"). % limit=` + jsonNumber(ruleLimit.Load())},
				},
			}
			_ = json.NewEncoder(w).Encode(sc)
		default:
			_, _ = w.Write([]byte(`{"ok":true,"version":"0.1.0","network":"memory"}`))
		}
	}))
	defer mockJudge.Close()

	// Create a realistic zero-plugin Obsidian vault folder on disk.
	vaultDir := filepath.Join(t.TempDir(), "MeinGehirn")
	if err := os.MkdirAll(filepath.Join(vaultDir, ".obsidian"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vaultDir, ".obsidian", "app.json"), []byte(`{"livePreview":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	notePath := filepath.Join(vaultDir, "projekte", "alpha.md")
	if err := os.MkdirAll(filepath.Dir(notePath), 0o755); err != nil {
		t.Fatal(err)
	}
	initialNote := "# Projekt Alpha\n\nVerknuepft mit [[Roadmap]].\n\n> [!LOCK]\n> GEHEIMES_LIMIT_85000_EUR\n"
	if err := os.WriteFile(notePath, []byte(initialNote), 0o600); err != nil {
		t.Fatal(err)
	}

	app, err := service.Open(ctx, service.Config{
		Network:          "memory",
		DataDir:          t.TempDir(),
		JudgeURL:         mockJudge.URL,
		JudgeBearerToken: "judge-tok",
	})
	if err != nil {
		t.Fatalf("service.Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	srv := New(app, "0.1.0-test")
	srv.AuthToken = "mem-secret-tok"

	doPost := func(path string, payload any) (int, map[string]any) {
		raw, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+srv.AuthToken)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}

	// 1. Attach Obsidian vault via HTTP -> siphons [!LOCK], skips .obsidian, and writes _nektar/ACTIVE_RULES.md.
	code, attachOut := doPost("/v1/vaults/attach", map[string]any{
		"path":  vaultDir,
		"space": "meingehirn",
	})
	if code != http.StatusOK || attachOut["ok"] != true {
		t.Fatalf("POST /v1/vaults/attach = %d: %+v", code, attachOut)
	}

	onDiskAlpha, err := os.ReadFile(notePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(onDiskAlpha), "GEHEIMES_LIMIT_85000_EUR") {
		t.Fatalf("expected [!LOCK] secret siphoned off disk, got:\n%s", string(onDiskAlpha))
	}
	if !strings.Contains(string(onDiskAlpha), "[!LOCKED]") {
		t.Fatalf("expected [!LOCKED] stub in Obsidian file, got:\n%s", string(onDiskAlpha))
	}

	mirrorPath := filepath.Join(vaultDir, "_nektar", "ACTIVE_RULES.md")
	mirrorBytes, err := os.ReadFile(mirrorPath)
	if err != nil {
		t.Fatalf("expected _nektar/ACTIVE_RULES.md written: %v", err)
	}
	mirrorText := string(mirrorBytes)
	if !strings.Contains(mirrorText, "Read-Only Mirror from Nektar") ||
		!strings.Contains(mirrorText, "## `finanzen`") ||
		!strings.Contains(mirrorText, "forbid_spend(C) :- banned(C).") ||
		!strings.Contains(mirrorText, "limit=500") {
		t.Fatalf("unexpected ACTIVE_RULES.md content:\n%s", mirrorText)
	}

	// 2. Verify _nektar/ACTIVE_RULES.md is NEVER ingested back into nektar-memory (zero dual management!).
	if err := os.WriteFile(mirrorPath, append(mirrorBytes, []byte("\nFAKE_USER_EDIT_IN_MIRROR_999\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := app.SyncWorkspace(ctx, vaultDir, "meingehirn", "main"); err != nil {
		t.Fatalf("SyncWorkspace: %v", err)
	}
	recalledMirror, err := app.Recall(ctx, service.RecallOptions{
		Space: "meingehirn",
		Query: "FAKE_USER_EDIT_IN_MIRROR_999",
	})
	if err != nil {
		t.Fatalf("Recall mirror probe: %v", err)
	}
	if len(recalledMirror) != 0 {
		t.Fatalf("CRITICAL: _nektar/ACTIVE_RULES.md was ingested back into memory! hits=%+v", recalledMirror)
	}

	// 3. Refresh rules mirror overwrites _nektar/ACTIVE_RULES.md cleanly from Robot Judge.
	ruleLimit.Store(750)
	rCode, rOut := doPost("/v1/vaults/refresh-rules", map[string]any{})
	if rCode != http.StatusOK || rOut["ok"] != true {
		t.Fatalf("POST /v1/vaults/refresh-rules = %d: %+v", rCode, rOut)
	}
	refreshedBytes, err := os.ReadFile(mirrorPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(refreshedBytes), "limit=750") || strings.Contains(string(refreshedBytes), "FAKE_USER_EDIT_IN_MIRROR_999") {
		t.Fatalf("expected refreshed ACTIVE_RULES.md with limit=750, got:\n%s", string(refreshedBytes))
	}

	// 4. Hermes -> Obsidian live projection: non-locked main note appears in vault; Locked L80 note NEVER touches disk!
	if _, err := app.Remember(ctx, "hermes", memengine.RememberInput{
		Shard: "meingehirn",
		Path:  "notizen/von-hermes.md",
		Text:  "# Idee aus Hermes\n\nDirekt sichtbar in Obsidian.",
	}); err != nil {
		t.Fatalf("Remember public/private note: %v", err)
	}
	projBytes, err := os.ReadFile(filepath.Join(vaultDir, "notizen", "von-hermes.md"))
	if err != nil || !strings.Contains(string(projBytes), "Direkt sichtbar in Obsidian") {
		t.Fatalf("expected projected Hermes note in Obsidian vault, err=%v content=%q", err, string(projBytes))
	}

	if _, err := app.Remember(ctx, "hermes", memengine.RememberInput{
		Shard: "meingehirn",
		Path:  "notizen/nur-tresor.md",
		Text:  "STRENG_GEHEIM_NIE_AUF_PLATTE",
		Level: memengine.LockedNoteLevel,
	}); err != nil {
		t.Fatalf("Remember locked note: %v", err)
	}
	if _, err := os.Stat(filepath.Join(vaultDir, "notizen", "nur-tresor.md")); !os.IsNotExist(err) {
		t.Fatalf("CRITICAL: Locked L80 note must never be projected onto disk! stat err=%v", err)
	}

	// 5. Live fsnotify edit in Obsidian -> automatically picked up in Nektar!
	liveNotePath := filepath.Join(vaultDir, "projekte", "live-edit.md")
	if err := os.WriteFile(liveNotePath, []byte("# Live Edit\n\nOBSIDIAN_LIVE_FSNOTIFY_TOKEN_42\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(4 * time.Second)
	foundLive := false
	for time.Now().Before(deadline) {
		hits, _ := app.Recall(ctx, service.RecallOptions{
			Space: "meingehirn",
			Query: "OBSIDIAN_LIVE_FSNOTIFY_TOKEN_42",
		})
		if len(hits) > 0 {
			foundLive = true
			break
		}
		time.Sleep(120 * time.Millisecond)
	}
	if !foundLive {
		t.Fatalf("expected live fsnotify watcher to ingest new Obsidian file within 4s")
	}
}

func jsonNumber(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

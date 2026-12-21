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

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/ingest"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func TestMaterializeObsidianReadOnlyRulesMirrorAndUnsealFence(t *testing.T) {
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

	// 1. Create a source Obsidian folder with YAML frontmatter, [[wikilinks]], and a > [!LOCK] secret.
	srcDir := filepath.Join(t.TempDir(), "SourceNotes")
	if err := os.MkdirAll(filepath.Join(srcDir, ".obsidian"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, ".obsidian", "app.json"), []byte(`{"livePreview":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	srcAlpha := filepath.Join(srcDir, "projekte", "alpha.md")
	if err := os.MkdirAll(filepath.Dir(srcAlpha), 0o755); err != nil {
		t.Fatal(err)
	}
	initialNote := "---\ntags: [projekt, q2]\n---\n\n# Projekt Alpha\n\nVerknuepft mit [[Roadmap]].\n\n> [!LOCK]\n> GEHEIMES_LIMIT_85000_EUR\n"
	if err := os.WriteFile(srcAlpha, []byte(initialNote), 0o600); err != nil {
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

	if _, err := app.Ingest(ctx, ingest.Request{Source: srcDir, Repo: "meingehirn"}); err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	// Wipe source folder completely to prove reconstruction comes 100% from fragments!
	if err := os.RemoveAll(srcDir); err != nil {
		t.Fatal(err)
	}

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

	// 2. HTTP /v1/materialize MUST reject unseal=true fail-closed!
	vaultDir := filepath.Join(t.TempDir(), "ObsidianOut")
	badCode, _ := doPost("/v1/materialize", map[string]any{
		"space":   "meingehirn",
		"outPath": vaultDir,
		"format":  "obsidian",
		"unseal":  true,
	})
	if badCode == http.StatusOK {
		t.Fatalf("expected HTTP /v1/materialize to reject unseal=true, got 200")
	}

	// 3. Safe materialize reconstructs alpha.md with YAML frontmatter + [!LOCKED] stub + MEMORY.md + _nektar/ACTIVE_RULES.md.
	code, matOut := doPost("/v1/materialize", map[string]any{
		"space":   "meingehirn",
		"outPath": vaultDir,
		"format":  "obsidian",
	})
	if code != http.StatusOK || matOut["ok"] != true {
		t.Fatalf("POST /v1/materialize = %d: %+v", code, matOut)
	}

	notePath := filepath.Join(vaultDir, "projekte", "alpha.md")
	onDiskAlpha, err := os.ReadFile(notePath)
	if err != nil {
		t.Fatal(err)
	}
	diskStr := string(onDiskAlpha)
	if strings.Contains(diskStr, "GEHEIMES_LIMIT_85000_EUR") {
		t.Fatalf("expected [!LOCK] secret redacted on disk, got:\n%s", diskStr)
	}
	if !strings.Contains(diskStr, "tags: [projekt, q2]") || !strings.Contains(diskStr, "[[Roadmap]]") || !strings.Contains(diskStr, "[!LOCKED]") {
		t.Fatalf("expected YAML frontmatter + [[Roadmap]] + [!LOCKED] stub preserved, got:\n%s", diskStr)
	}

	mirrorPath := filepath.Join(vaultDir, "_nektar", "ACTIVE_RULES.md")
	mirrorBytes, err := os.ReadFile(mirrorPath)
	if err != nil {
		t.Fatalf("expected _nektar/ACTIVE_RULES.md written: %v", err)
	}
	mirrorText := string(mirrorBytes)
	if !strings.Contains(mirrorText, "Read-Only Mirror from Nektar") ||
		!strings.Contains(mirrorText, "## `finanzen`") ||
		!strings.Contains(mirrorText, "limit=500") {
		t.Fatalf("unexpected ACTIVE_RULES.md content:\n%s", mirrorText)
	}

	// 4. Verify _nektar/ACTIVE_RULES.md & .nektar-materialize.json are NEVER ingested back into memory!
	if err := os.WriteFile(mirrorPath, append(mirrorBytes, []byte("\nFAKE_USER_EDIT_IN_MIRROR_999\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Ingest(ctx, ingest.Request{Source: vaultDir, Repo: "meingehirn"}); err != nil {
		t.Fatalf("re-ingest vaultDir: %v", err)
	}
	recalledMirror, err := app.Recall(ctx, service.RecallOptions{
		Space: "meingehirn",
		Query: "FAKE_USER_EDIT_IN_MIRROR_999",
	})
	if err != nil {
		t.Fatalf("Recall mirror probe: %v", err)
	}
	for _, hit := range recalledMirror {
		if strings.Contains(hit.Text, "FAKE_USER_EDIT_IN_MIRROR_999") || strings.Contains(hit.Path, "_nektar") {
			t.Fatalf("CRITICAL: _nektar/ACTIVE_RULES.md was ingested back into memory! hit=%+v", hit)
		}
	}

	// 5. Free-standing Hermes note + rule update materialize cleanly on demand, while L80 note stays redacted!
	ruleLimit.Store(750)
	if _, err := app.Remember(ctx, "hermes", memengine.RememberInput{
		Shard: "meingehirn",
		Path:  "notizen/von-hermes.md",
		Text:  "# Idee aus Hermes\n\nDirekt sichtbar bei Rekonstruktion.",
	}); err != nil {
		t.Fatalf("Remember note: %v", err)
	}
	if _, err := app.Remember(ctx, "hermes", memengine.RememberInput{
		Shard: "meingehirn",
		Path:  "notizen/nur-tresor.md",
		Text:  "STRENG_GEHEIM_NIE_AUF_PLATTE",
		Level: memengine.LockedNoteLevel,
	}); err != nil {
		t.Fatalf("Remember locked note: %v", err)
	}

	code2, _ := doPost("/v1/materialize", map[string]any{
		"space":   "meingehirn",
		"outPath": vaultDir,
		"format":  "obsidian",
		"force":   true,
	})
	if code2 != http.StatusOK {
		t.Fatalf("second materialize failed: %d", code2)
	}

	projBytes, err := os.ReadFile(filepath.Join(vaultDir, "notizen", "von-hermes.md"))
	if err != nil || !strings.Contains(string(projBytes), "Direkt sichtbar bei Rekonstruktion") {
		t.Fatalf("expected materialized Hermes note, err=%v content=%q", err, string(projBytes))
	}
	lockedBytes, err := os.ReadFile(filepath.Join(vaultDir, "notizen", "nur-tresor.md"))
	if err != nil {
		t.Fatalf("expected redacted placeholder file for locked note: %v", err)
	}
	if strings.Contains(string(lockedBytes), "STRENG_GEHEIM_NIE_AUF_PLATTE") || !strings.Contains(string(lockedBytes), "[!LOCKED]") {
		t.Fatalf("CRITICAL: L80 secret leaked or missing [!LOCKED] stub:\n%s", string(lockedBytes))
	}
	refreshedMirror, _ := os.ReadFile(mirrorPath)
	if !strings.Contains(string(refreshedMirror), "limit=750") {
		t.Fatalf("expected refreshed ACTIVE_RULES.md with limit=750, got:\n%s", string(refreshedMirror))
	}
}

func jsonNumber(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

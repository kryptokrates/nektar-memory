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
	"testing"

	"github.com/kryptokrates/nektar-memory/internal/ingest"
	"github.com/kryptokrates/nektar-memory/internal/mdsync"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func TestProofOverlayAndObsidianHeadlessAPI(t *testing.T) {
	ctx := context.Background()
	app, err := service.Open(ctx, service.Config{Network: "memory", DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("open service: %v", err)
	}
	defer func() { _ = app.Close() }()

	srv := New(app, "0.1.0-test")
	srv.AuthToken = "obsidian-test-token"

	// 1. Standalone HTML browser UI routes must be completely absent (404).
	for _, removed := range []string{"/vault", "/vault/item?space=x&seq=1"} {
		req := httptest.NewRequest(http.MethodGet, removed, nil)
		req.Header.Set("Authorization", "Bearer "+srv.AuthToken)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for removed HTML route %s, got %d", removed, rec.Code)
		}
	}

	// 2. Shatter note with a public section + a [!LOCK] secret into fragments, then materialize -> 1-line clean [!LOCKED] stub (no http:// URL).
	srcDir := t.TempDir()
	srcNote := filepath.Join(srcDir, "01_Projects", "AlpenSprint.md")
	if err := os.MkdirAll(filepath.Dir(srcNote), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	origMD := "# AlpenSprint\n\nLaunch in Zurich Q2.\n\n> [!LOCK]\n> IBAN: CH93-SECRET-777\n"
	if err := os.WriteFile(srcNote, []byte(origMD), 0o644); err != nil {
		t.Fatalf("write note: %v", err)
	}
	ingRes, err := app.Ingest(ctx, ingest.Request{Source: srcDir, Repo: "alpen-ov"})
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if ingRes.SiphonedLocks != 1 || len(ingRes.LockedSeqs) != 1 {
		t.Fatalf("expected 1 siphoned Level-80 lock, got %+v", ingRes)
	}
	seq := ingRes.LockedSeqs[0]

	vaultDir := t.TempDir()
	notePath := filepath.Join(vaultDir, "01_Projects", "AlpenSprint.md")
	if _, err := app.MaterializeSafe(ctx, service.MaterializeInput{
		Space:   "alpen-ov",
		OutPath: vaultDir,
		Format:  "obsidian",
	}); err != nil {
		t.Fatalf("materialize: %v", err)
	}

	diskBytes, err := os.ReadFile(notePath)
	if err != nil {
		t.Fatalf("read disk note: %v", err)
	}
	diskStr := string(diskBytes)
	if strings.Contains(diskStr, "CH93-SECRET-777") || strings.Contains(diskStr, "http://127.0.0.1") {
		t.Fatalf("expected clean 1-line [!LOCKED] stub with zero plaintext & zero browser URL:\n%s", diskStr)
	}
	plan := mdsync.ParseMarkdownPlan("01_Projects/AlpenSprint.md", diskBytes)
	if len(plan.LockedStubs) != 1 || plan.LockedStubs[0].Seq != seq {
		t.Fatalf("stub parse failed: %+v", plan.LockedStubs)
	}

	// 3a. Non-app:// extension/web origins are rejected by default unless listed in NEKTAR_ALLOWED_ORIGINS.
	reqDefaultDeny := httptest.NewRequest(http.MethodPost, "/v1/vault/items/list", strings.NewReader(`{}`))
	reqDefaultDeny.Header.Set("Origin", "chrome-extension://unlisted-ext")
	reqDefaultDeny.Header.Set("Sec-Fetch-Site", "cross-site")
	reqDefaultDeny.Header.Set("Authorization", "Bearer "+srv.AuthToken)
	recDefaultDeny := httptest.NewRecorder()
	srv.ServeHTTP(recDefaultDeny, reqDefaultDeny)
	if recDefaultDeny.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unconfigured extension origin, got %d", recDefaultDeny.Code)
	}

	// 3b. Local desktop app:// origins work out of the box (zero env-var friction) when authenticated,
	// and MUST still fail closed (401) without a valid Bearer token.
	reqNoAuth := httptest.NewRequest(http.MethodPost, "/v1/vault/items/read", strings.NewReader(`{"space":"alpen-ov","seq":1}`))
	reqNoAuth.Header.Set("Origin", "app://obsidian.md")
	reqNoAuth.Header.Set("Sec-Fetch-Site", "cross-site")
	reqNoAuth.Header.Set("X-Nektar-CSRF", "1")
	recNoAuth := httptest.NewRecorder()
	srv.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", recNoAuth.Code)
	}

	// 4. Evil cross-origin website must be blocked (403) even with a header.
	reqEvil := httptest.NewRequest(http.MethodPost, "/v1/vault/items/list", strings.NewReader(`{}`))
	reqEvil.Header.Set("Origin", "https://evil.example")
	reqEvil.Header.Set("Sec-Fetch-Site", "cross-site")
	reqEvil.Header.Set("Authorization", "Bearer "+srv.AuthToken)
	recEvil := httptest.NewRecorder()
	srv.ServeHTTP(recEvil, reqEvil)
	if recEvil.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for evil cross-origin site, got %d", recEvil.Code)
	}

	// Helper simulating Obsidian Desktop (`Origin: app://obsidian.md` + Bearer http-token).
	callObsidian := func(method, endpoint string, payload any) *httptest.ResponseRecorder {
		var body bytes.Buffer
		if payload != nil {
			_ = json.NewEncoder(&body).Encode(payload)
		}
		req := httptest.NewRequest(method, endpoint, &body)
		req.Header.Set("Origin", "app://obsidian.md")
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.Header.Set("Authorization", "Bearer "+srv.AuthToken)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// 5. Proof Overlay on untouched note -> section verified + 1 locked stub (no plaintext) + invalid receipt detection.
	bogusTok := "nektarr1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	recOv := callObsidian(http.MethodPost, "/v1/spaces/alpen-ov/proof-overlay", map[string]any{
		"path":    "01_Projects/AlpenSprint.md",
		"content": diskStr,
	})
	if recOv.Code != http.StatusOK {
		t.Fatalf("proof-overlay failed: %d %s", recOv.Code, recOv.Body.String())
	}
	if recOv.Header().Get("Access-Control-Allow-Origin") != "app://obsidian.md" {
		t.Fatalf("expected Obsidian CORS header, got %q", recOv.Header().Get("Access-Control-Allow-Origin"))
	}
	var ovResp struct {
		OK      bool                     `json:"ok"`
		Overlay service.NoteProofOverlay `json:"overlay"`
	}
	if err := json.Unmarshal(recOv.Body.Bytes(), &ovResp); err != nil || !ovResp.OK {
		t.Fatalf("decode overlay: %v %s", err, recOv.Body.String())
	}
	if ovResp.Overlay.Summary.VerifiedSections != 1 || ovResp.Overlay.Summary.LockedCount != 1 {
		t.Fatalf("expected 1 verified section & 1 locked stub, got %+v", ovResp.Overlay.Summary)
	}
	if len(ovResp.Overlay.LockedStubs) != 1 || !ovResp.Overlay.LockedStubs[0].Exists {
		t.Fatalf("expected existing locked stub metadata, got %+v", ovResp.Overlay.LockedStubs)
	}
	if strings.Contains(recOv.Body.String(), "CH93-SECRET-777") {
		t.Fatalf("proof-overlay must NEVER leak locked secret plaintext")
	}

	// 6. Proof Overlay on edited note with bogus receipt -> section marked "modified" + receipt marked "INVALID".
	recMod := callObsidian(http.MethodPost, "/v1/spaces/alpen-ov/proof-overlay", map[string]any{
		"path":    "01_Projects/AlpenSprint.md",
		"content": diskStr + "\nUnsaved edit line with receipt " + bogusTok + "\n",
	})
	if recMod.Code != http.StatusOK {
		t.Fatalf("modified proof-overlay failed: %d %s", recMod.Code, recMod.Body.String())
	}
	var modResp struct {
		OK      bool                     `json:"ok"`
		Overlay service.NoteProofOverlay `json:"overlay"`
	}
	if err := json.Unmarshal(recMod.Body.Bytes(), &modResp); err != nil || !modResp.OK {
		t.Fatalf("decode mod overlay: %v", err)
	}
	if modResp.Overlay.Summary.ModifiedSections != 1 || modResp.Overlay.Summary.InvalidReceipts != 1 {
		t.Fatalf("expected 1 modified section & 1 invalid receipt, got %+v", modResp.Overlay.Summary)
	}

	// 7. In-RAM Read -> Save Encrypted -> Unlock back to Obsidian via Bearer API.
	recRead := callObsidian(http.MethodPost, "/v1/vault/items/read", map[string]any{"space": "alpen-ov", "seq": seq})
	if recRead.Code != http.StatusOK || !strings.Contains(recRead.Body.String(), "CH93-SECRET-777") {
		t.Fatalf("vault/items/read failed: %d %s", recRead.Code, recRead.Body.String())
	}
	recSave := callObsidian(http.MethodPost, "/v1/vault/items/save", map[string]any{
		"space": "alpen-ov",
		"seq":   seq,
		"text":  "IBAN: CH93-IN-OBSIDIAN-EDIT",
	})
	if recSave.Code != http.StatusOK {
		t.Fatalf("vault/items/save failed: %d %s", recSave.Code, recSave.Body.String())
	}
	var saveResp struct {
		OK   bool                    `json:"ok"`
		Item service.LockedVaultItem `json:"item"`
	}
	_ = json.Unmarshal(recSave.Body.Bytes(), &saveResp)
	afterSave, _ := os.ReadFile(notePath)
	if strings.Contains(string(afterSave), "CH93-IN-OBSIDIAN-EDIT") || !strings.Contains(string(afterSave), "[!LOCKED]") {
		t.Fatalf("expected encrypted stub on disk after save, got:\n%s", string(afterSave))
	}

	recUnlock := callObsidian(http.MethodPost, "/v1/vault/items/unlock", map[string]any{
		"space": "alpen-ov",
		"seq":   saveResp.Item.Seq,
	})
	if recUnlock.Code != http.StatusOK {
		t.Fatalf("vault/items/unlock failed: %d %s", recUnlock.Code, recUnlock.Body.String())
	}
	afterUnlock, _ := os.ReadFile(notePath)
	if !strings.Contains(string(afterUnlock), "CH93-IN-OBSIDIAN-EDIT") || strings.Contains(string(afterUnlock), "[!LOCKED]") {
		t.Fatalf("expected plain unlocked Markdown on disk, got:\n%s", string(afterUnlock))
	}
}

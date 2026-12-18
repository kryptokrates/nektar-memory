package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-memory/internal/mdsync"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func TestVaultViewerSecurityAndLifecycle(t *testing.T) {
	ctx := context.Background()
	app, err := service.Open(ctx, service.Config{Network: "memory"})
	if err != nil {
		t.Fatalf("open service: %v", err)
	}
	defer func() { _ = app.Close() }()

	srv := New(app, "0.1.0-test")
	srv.AuthToken = "super-secret-daemon-token"

	vaultDir := t.TempDir()
	notePath := filepath.Join(vaultDir, "01_Projects", "AlpenSprint.md")
	if err := os.MkdirAll(filepath.Dir(notePath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	origMD := "# AlpenSprint\n\nPublic launch plan.\n\n> [!LOCK]\n> IBAN: CH93-0076-2011-6238-5295-7\n"
	if err := os.WriteFile(notePath, []byte(origMD), 0o644); err != nil {
		t.Fatalf("write note: %v", err)
	}

	att, err := app.AttachVault(ctx, vaultDir, "alpen-test")
	if err != nil {
		t.Fatalf("attach vault: %v", err)
	}
	defer func() { _, _ = app.DetachVault(vaultDir) }()
	if att.Sync == nil || att.Sync.SiphonedOnlyMe != 1 {
		t.Fatalf("expected 1 siphoned secret, got %+v", att.Sync)
	}
	seq := att.Sync.OnlyMeSeqs[0]

	diskBytes, err := os.ReadFile(notePath)
	if err != nil {
		t.Fatalf("read disk note: %v", err)
	}
	diskStr := string(diskBytes)
	if strings.Contains(diskStr, "CH93-0076") {
		t.Fatalf("plaintext secret leaked on disk:\n%s", diskStr)
	}
	if !strings.Contains(diskStr, "/vault/item?space=alpen-test&seq=") {
		t.Fatalf("expected clickable 1-click viewer URL in stub:\n%s", diskStr)
	}
	plan := mdsync.ParseMarkdownPlan("01_Projects/AlpenSprint.md", diskBytes)
	if len(plan.LockedStubs) != 1 || plan.LockedStubs[0].Memory != "alpen-test" || plan.LockedStubs[0].Seq != seq {
		t.Fatalf("stub failed round-trip parse: %+v", plan.LockedStubs)
	}

	// Security 1: DNS rebinding Host must be blocked (403).
	reqEvilHost := httptest.NewRequest(http.MethodGet, "/vault/item?space=alpen-test&seq=1", nil)
	reqEvilHost.Host = "evil.example:18422"
	recEvilHost := httptest.NewRecorder()
	srv.ServeHTTP(recEvilHost, reqEvilHost)
	if recEvilHost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback host, got %d", recEvilHost.Code)
	}

	// Security 2: cross-site navigation (e.g. window.open from hostile website) must be blocked (403).
	reqCross := httptest.NewRequest(http.MethodGet, "/vault/item?space=alpen-test&seq=1", nil)
	reqCross.Host = "127.0.0.1:18422"
	reqCross.Header.Set("Sec-Fetch-Site", "cross-site")
	recCross := httptest.NewRecorder()
	srv.ServeHTTP(recCross, reqCross)
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site viewer open, got %d", recCross.Code)
	}

	// Security 3: unauthenticated API read without session cookie/CSRF must fail closed (401).
	reqUnauth := httptest.NewRequest(http.MethodPost, "/vault/api/read", strings.NewReader(`{"space":"alpen-test","seq":1}`))
	reqUnauth.Host = "127.0.0.1:18422"
	recUnauth := httptest.NewRecorder()
	srv.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated vault API read, got %d", recUnauth.Code)
	}

	// Happy path 1: Open local viewer page on loopback (like clicking link in Obsidian).
	reqPage := httptest.NewRequest(http.MethodGet, "/vault/item?space=alpen-test&seq=1", nil)
	reqPage.Host = "127.0.0.1:18422"
	reqPage.Header.Set("Sec-Fetch-Site", "none")
	recPage := httptest.NewRecorder()
	srv.ServeHTTP(recPage, reqPage)
	if recPage.Code != http.StatusOK {
		t.Fatalf("expected 200 on local vault page, got %d: %s", recPage.Code, recPage.Body.String())
	}
	pageHTML := recPage.Body.String()
	if strings.Contains(pageHTML, "CH93-0076") {
		t.Fatalf("GET /vault/item must NEVER embed plaintext secret in HTML")
	}
	var sidCookie *http.Cookie
	for _, c := range recPage.Result().Cookies() {
		if c.Name == vaultSessionCookieName {
			sidCookie = c
			break
		}
	}
	if sidCookie == nil || !sidCookie.HttpOnly || sidCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected HttpOnly SameSite=Strict session cookie, got %+v", sidCookie)
	}
	reCSRF := regexp.MustCompile(`const CSRF = "([0-9a-f]{64})";`)
	m := reCSRF.FindStringSubmatch(pageHTML)
	if len(m) != 2 {
		t.Fatalf("expected embedded 64-hex CSRF nonce in viewer page")
	}
	csrf := m[1]

	postViewer := func(endpoint string, payload any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, endpoint, bytes.NewReader(raw))
		req.Host = "127.0.0.1:18422"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("X-Nektar-CSRF", "1")
		req.Header.Set(vaultCSRFHeaderName, csrf)
		req.AddCookie(sidCookie)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// Happy path 2: Read decrypted secret via viewer session.
	recRead := postViewer("/vault/api/read", map[string]any{"space": "alpen-test", "seq": seq})
	if recRead.Code != http.StatusOK {
		t.Fatalf("vault/api/read failed: %d %s", recRead.Code, recRead.Body.String())
	}
	var readResp struct {
		OK   bool                    `json:"ok"`
		Item service.LockedVaultItem `json:"item"`
	}
	if err := json.Unmarshal(recRead.Body.Bytes(), &readResp); err != nil || !readResp.OK {
		t.Fatalf("decode read resp: %v %s", err, recRead.Body.String())
	}
	if !strings.Contains(readResp.Item.Text, "CH93-0076") || !readResp.Item.HasDiskStub || !readResp.Item.CanUnlockToDisk {
		t.Fatalf("unexpected read item: %+v", readResp.Item)
	}

	// Happy path 3: Edit & save encrypted revision -> disk stays secret-free and stub link updates to new seq!
	recSave := postViewer("/vault/api/save", map[string]any{
		"space": "alpen-test",
		"seq":   seq,
		"text":  "IBAN: CH93-UPDATED-SECRET-999",
	})
	if recSave.Code != http.StatusOK {
		t.Fatalf("vault/api/save failed: %d %s", recSave.Code, recSave.Body.String())
	}
	var saveResp struct {
		OK   bool                    `json:"ok"`
		Item service.LockedVaultItem `json:"item"`
	}
	if err := json.Unmarshal(recSave.Body.Bytes(), &saveResp); err != nil || !saveResp.OK {
		t.Fatalf("decode save resp: %v %s", err, recSave.Body.String())
	}
	newSeq := saveResp.Item.Seq
	if newSeq <= seq || !strings.Contains(saveResp.Item.Text, "CH93-UPDATED-SECRET-999") {
		t.Fatalf("expected updated seq > %d and new text, got %+v", seq, saveResp.Item)
	}
	diskAfterSave, _ := os.ReadFile(notePath)
	if strings.Contains(string(diskAfterSave), "CH93-UPDATED-SECRET-999") {
		t.Fatalf("updated secret leaked onto disk:\n%s", string(diskAfterSave))
	}
	planAfterSave := mdsync.ParseMarkdownPlan("01_Projects/AlpenSprint.md", diskAfterSave)
	if len(planAfterSave.LockedStubs) != 1 || planAfterSave.LockedStubs[0].Seq != newSeq {
		t.Fatalf("expected disk stub updated to seq %d, got %+v\n%s", newSeq, planAfterSave.LockedStubs, string(diskAfterSave))
	}

	// Happy path 4: Unlock back to Obsidian (.md) -> plain Markdown restored without [!LOCK] or [!LOCKED]!
	recUnlock := postViewer("/vault/api/unlock", map[string]any{"space": "alpen-test", "seq": newSeq})
	if recUnlock.Code != http.StatusOK {
		t.Fatalf("vault/api/unlock failed: %d %s", recUnlock.Code, recUnlock.Body.String())
	}
	diskAfterUnlock, _ := os.ReadFile(notePath)
	unlockedStr := string(diskAfterUnlock)
	if !strings.Contains(unlockedStr, "CH93-UPDATED-SECRET-999") {
		t.Fatalf("expected unlocked plaintext back in Obsidian file:\n%s", unlockedStr)
	}
	if strings.Contains(unlockedStr, "[!LOCKED]") || strings.Contains(unlockedStr, "[!LOCK]") {
		t.Fatalf("expected plain unlocked Markdown without [!LOCK]/[!LOCKED] wrapper:\n%s", unlockedStr)
	}
}

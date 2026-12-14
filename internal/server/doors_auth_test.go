package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func TestHeadlessAuthCSRFDoorsAndReadyz(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	app, err := service.Open(ctx, service.Config{
		DataDir:  filepath.Join(tmp, "mem"),
		Network:  "memory",
		InMemory: true,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	srv := New(app, "0.2.0-test")
	srv.AuthToken = "test-secret-token-1234567890"

	// 1. Public health, readyz, and unified console redirect work without token.
	for _, p := range []string{"/v1/health", "/readyz"} {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest(http.MethodGet, p, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", p, w.Code, w.Body.String())
		}
	}
	wRedir := httptest.NewRecorder()
	srv.ServeHTTP(wRedir, httptest.NewRequest(http.MethodGet, "/", nil))
	if wRedir.Code != http.StatusFound || !strings.HasSuffix(wRedir.Header().Get("Location"), "/brain") {
		t.Fatalf("GET / expected 302 to /brain, got %d loc=%q", wRedir.Code, wRedir.Header().Get("Location"))
	}

	// 2. Unauthenticated API call fails closed with 401.
	wUnauth := httptest.NewRecorder()
	srv.ServeHTTP(wUnauth, httptest.NewRequest(http.MethodGet, "/v1/spaces", nil))
	if wUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", wUnauth.Code)
	}

	// 3. Cross-origin browser POST fails closed with 403 even with valid token.
	badOrigin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18422/v1/doors/my-brain/import", strings.NewReader(`{"ledgerEnv":"A=1"}`))
	badOrigin.Header.Set("Authorization", "Bearer "+srv.AuthToken)
	badOrigin.Header.Set("Origin", "https://evil.example")
	wBad := httptest.NewRecorder()
	srv.ServeHTTP(wBad, badOrigin)
	if wBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin POST, got %d: %s", wBad.Code, wBad.Body.String())
	}

	// 4. Authenticated Doors import -> status (zero secret leak) -> enroll -> revoke!
	importBody, _ := json.Marshal(map[string]string{
		"ledgerEnv": "STRIPE_DOOR=sk_live_never_return_plaintext\n",
	})
	reqImp := httptest.NewRequest(http.MethodPost, "/v1/doors/my-brain/import", bytes.NewReader(importBody))
	reqImp.Header.Set("Authorization", "Bearer "+srv.AuthToken)
	wImp := httptest.NewRecorder()
	srv.ServeHTTP(wImp, reqImp)
	if wImp.Code != http.StatusOK || strings.Contains(wImp.Body.String(), "sk_live_never_return_plaintext") {
		t.Fatalf("POST /v1/doors/my-brain/import = %d body=%s", wImp.Code, wImp.Body.String())
	}

	reqSt := httptest.NewRequest(http.MethodGet, "/v1/doors/my-brain", nil)
	reqSt.Header.Set("Authorization", "Bearer "+srv.AuthToken)
	wSt := httptest.NewRecorder()
	srv.ServeHTTP(wSt, reqSt)
	if wSt.Code != http.StatusOK || !strings.Contains(wSt.Body.String(), "bsecret://my-brain/STRIPE_DOOR") || strings.Contains(wSt.Body.String(), "sk_live_never_return_plaintext") {
		t.Fatalf("GET /v1/doors/my-brain = %d body=%s", wSt.Code, wSt.Body.String())
	}

	// Enroll + revoke second device key.
	port2, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: filepath.Join(tmp, "laptop")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = port2.Close() }()
	enrollBody, _ := json.Marshal(map[string]string{"pubHex": port2.IdentityPubHex(), "label": "laptop"})
	reqEnr := httptest.NewRequest(http.MethodPost, "/v1/doors/my-brain/enroll", bytes.NewReader(enrollBody))
	reqEnr.Header.Set("Authorization", "Bearer "+srv.AuthToken)
	wEnr := httptest.NewRecorder()
	srv.ServeHTTP(wEnr, reqEnr)
	if wEnr.Code != http.StatusOK {
		t.Fatalf("POST enroll = %d: %s", wEnr.Code, wEnr.Body.String())
	}

	revBody, _ := json.Marshal(map[string]string{"pubHex": port2.IdentityPubHex()})
	reqRev := httptest.NewRequest(http.MethodPost, "/v1/doors/my-brain/revoke", bytes.NewReader(revBody))
	reqRev.Header.Set("Authorization", "Bearer "+srv.AuthToken)
	wRev := httptest.NewRecorder()
	srv.ServeHTTP(wRev, reqRev)
	if wRev.Code != http.StatusOK || !strings.Contains(wRev.Body.String(), `"epoch":2`) {
		t.Fatalf("POST revoke = %d: %s", wRev.Code, wRev.Body.String())
	}
}

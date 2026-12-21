package server_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-memory/internal/server"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func TestLoopbackRedTeam_DNSRebindingBrowserCSRFBearerAndMaxBody(t *testing.T) {
	ctx := context.Background()
	app, err := service.Open(ctx, service.Config{
		DataDir: t.TempDir(),
		Network: "memory",
	})
	if err != nil {
		t.Fatalf("service.Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	t.Setenv("NEKTAR_MEMORY_TOKEN", "secret-loopback-bearer-token-64hex0123456789abcdef")
	srv := server.New(app, "1.1.2")
	ts := httptest.NewServer(srv)
	defer ts.Close()
	hc := ts.Client()

	// 1. Real Loopback TCP DNS-Rebinding Attack (`Host: evil.rebind.test:18422` + `Origin: http://evil.rebind.test:18422`)
	//    MUST be rejected with 403 BEFORE granting Access-Control-Allow-Origin or reaching health/API routes!
	for _, path := range []string{"/v1/spaces", "/v1/recall", "/v1/remember", "/mcp", "/v1/health"} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+path, strings.NewReader(`{}`))
		req.Host = "evil.rebind.test:18422"
		req.Header.Set("Origin", "http://evil.rebind.test:18422")
		req.Header.Set("Authorization", "Bearer "+srv.AuthToken)
		resp, dErr := hc.Do(req)
		if dErr != nil {
			t.Fatalf("DNS-rebinding request %s failed: %v", path, dErr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("DNS-rebinding Host on %s must return 403, got %d", path, resp.StatusCode)
		}
		if acao := resp.Header.Get("Access-Control-Allow-Origin"); acao != "" {
			t.Fatalf("DNS-rebinding Host on %s leaked Access-Control-Allow-Origin=%q", path, acao)
		}
	}

	// 2. Drive-by Browser Cross-Site CSRF (`Origin: https://evil.example` + `Sec-Fetch-Site: cross-site`)
	for _, path := range []string{"/v1/remember", "/v1/recall", "/v1/dock/apply", "/mcp"} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+path, strings.NewReader(`{"text":"pwn"}`))
		req.Header.Set("Origin", "https://evil.example")
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.Header.Set("Authorization", "Bearer "+srv.AuthToken)
		resp, dErr := hc.Do(req)
		if dErr != nil {
			t.Fatalf("CSRF request %s failed: %v", path, dErr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("cross-site browser mutation on %s must return 403, got %d", path, resp.StatusCode)
		}
	}

	// 3. Missing or 1-char-mutated Bearer token on sensitive routes -> 401 Unauthorized.
	for _, tok := range []string{"", "Bearer wrong-token", "Bearer " + srv.AuthToken[:len(srv.AuthToken)-1] + "X"} {
		for _, path := range []string{"/v1/spaces", "/v1/sessions", "/mcp"} {
			method := http.MethodGet
			if path == "/mcp" {
				method = http.MethodPost
			}
			req, _ := http.NewRequestWithContext(ctx, method, ts.URL+path, nil)
			if tok != "" {
				req.Header.Set("Authorization", tok)
			}
			resp, dErr := hc.Do(req)
			if dErr != nil {
				t.Fatalf("auth test %s %s failed: %v", method, path, dErr)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("unauthenticated %s %s with token=%q must return 401, got %d", method, path, tok, resp.StatusCode)
			}
		}
	}

	// 4. Oversized payload (> 8 MiB) on `/v1/remember` -> rejected cleanly without OOM.
	oversized := bytes.Repeat([]byte("A"), (8<<20)+4096)
	bigPayload := append([]byte(`{"text":"`), append(oversized, []byte(`"}`)...)...)
	bigReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/v1/remember", bytes.NewReader(bigPayload))
	bigReq.Header.Set("Content-Type", "application/json")
	bigReq.Header.Set("Authorization", "Bearer "+srv.AuthToken)
	bigResp, bErr := hc.Do(bigReq)
	if bErr == nil {
		_ = bigResp.Body.Close()
		if bigResp.StatusCode == http.StatusOK {
			t.Fatalf("expected >8MiB body on /v1/remember to be rejected, got 200")
		}
	}

	// 5. Legitimate loopback CLI & Obsidian desktop (`Origin: app://obsidian.md` + valid Bearer token) -> 200 OK!
	okReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/v1/spaces", nil)
	okReq.Header.Set("Origin", "app://obsidian.md")
	okReq.Header.Set("Authorization", "Bearer "+srv.AuthToken)
	okResp, oErr := hc.Do(okReq)
	if oErr != nil {
		t.Fatalf("legitimate request failed: %v", oErr)
	}
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK || okResp.Header.Get("Access-Control-Allow-Origin") != "app://obsidian.md" {
		t.Fatalf("expected authenticated Obsidian desktop request to succeed (200 + CORS), got %d hdr=%q",
			okResp.StatusCode, okResp.Header.Get("Access-Control-Allow-Origin"))
	}
}

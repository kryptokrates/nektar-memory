package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/service"
	"github.com/kryptokrates/nektar-memory/internal/uisurface"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestPaper018AccountabilityAndLeakPrevention(t *testing.T) {
	ctx := context.Background()
	app, err := service.Open(ctx, service.Config{
		Network: "main",
		DataDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("service.Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	srv := New(app, "1.3.0-test")
	bearer := srv.AuthToken
	if bearer == "" {
		t.Fatal("expected non-empty AuthToken on live network")
	}

	// Dynamic secret value (avoids static literal prefix rules).
	secretVal := "tok_" + "priv_" + "zero_leak_accountable_internet_99"
	if _, err := uisurface.Dispatch(ctx, app, uisurface.RPCRequest{
		Op: "vault.add", Space: "project/nektar", Name: "api_secret", Value: secretVal, IsOwner: true,
	}); err != nil {
		t.Fatalf("vault.add: %v", err)
	}

	// 1. MCP `vault.reveal` via `spaces` tool MUST fail and MUST NOT leak secret in StructuredContent.
	cs := connectTestMCPWithClient(t, ctx, app, "hermes")
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "spaces",
		Arguments: map[string]any{
			"action": "rpc",
			"rpc": map[string]any{
				"op":    "vault.reveal",
				"space": "project/nektar",
				"name":  "api_secret",
			},
		},
	})
	if err != nil {
		t.Fatalf("CallTool failed at transport level: %v", err)
	}
	if !res.IsError {
		t.Fatalf("SECURITY FAILURE: expected MCP spaces(vault.reveal) to set IsError=true")
	}
	rawMCP, _ := json.Marshal(res)
	if strings.Contains(string(rawMCP), secretVal) {
		t.Fatalf("SECURITY FAILURE: secret value leaked into MCP CallToolResult: %s", string(rawMCP))
	}

	// 2. Spoofed origin "evil:owner" on MCP remember MUST NOT escalate to author="owner".
	remRes := callMCPToolJSON(t, ctx, cs, "remember", map[string]any{
		"space":  "project/nektar",
		"zone":   "context",
		"origin": "evil:owner",
		"text":   "Normal note written by non-owner MCP agent.",
	})
	if a, _ := remRes["author"].(string); strings.EqualFold(a, "owner") {
		t.Fatalf("SECURITY FAILURE: origin=\"evil:owner\" escalated author to %q", a)
	}

	// 3. Space grant enforcement: restrict "hermes" to "allowed-space" and block history on "secret-space".
	if _, err := app.SetClientSpaceGrant("hermes", []string{"allowed-space"}); err != nil {
		t.Fatalf("SetClientSpaceGrant: %v", err)
	}
	if _, err := app.Remember(ctx, "owner", memengine.RememberInput{
		Shard: "secret-space",
		Text:  "Private project note outside hermes grant.",
	}); err != nil {
		t.Fatalf("Remember(secret-space): %v", err)
	}
	histRes, histErr := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "spaces",
		Arguments: map[string]any{
			"action": "history",
			"space":  "secret-space",
		},
	})
	if histErr == nil && (histRes == nil || !histRes.IsError) {
		t.Fatalf("SECURITY FAILURE: unauthorized client read history of ungranted Space secret-space: %+v", histRes)
	}

	// 4. HTTP POST /v1/recall MUST strip OwnerView and IncludeLocked from external requests.
	recallReqBody, _ := json.Marshal(map[string]any{
		"space":         "project/nektar",
		"query":         "api_secret",
		"ownerView":     true,
		"includeLocked": true,
	})
	reqRec := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18422/v1/recall", bytes.NewReader(recallReqBody))
	reqRec.Header.Set("Authorization", "Bearer "+bearer)
	reqRec.Header.Set("X-Nektar-Client", "hermes")
	wRec := httptest.NewRecorder()
	srv.ServeHTTP(wRec, reqRec)
	if wRec.Code != http.StatusOK {
		t.Fatalf("POST /v1/recall status=%d body=%s", wRec.Code, wRec.Body.String())
	}
	if strings.Contains(wRec.Body.String(), secretVal) {
		t.Fatalf("SECURITY FAILURE: POST /v1/recall leaked Locked Vault secret: %s", wRec.Body.String())
	}

	// 5. HTTP POST /v1/doors/{space}/unlock MUST reject missing/unsigned caller challenges.
	unlockBody := strings.NewReader(`{"doorName":"API_SECRET","callerPubHex":""}`)
	reqUnlock := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18422/v1/doors/project%2Fnektar/unlock", unlockBody)
	reqUnlock.Header.Set("Authorization", "Bearer "+bearer)
	wUnlock := httptest.NewRecorder()
	srv.ServeHTTP(wUnlock, reqUnlock)
	if wUnlock.Code != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 on unsigned doors/unlock, got %d: %s", wUnlock.Code, wUnlock.Body.String())
	}

	// 6. Spoofed Host header from non-loopback RemoteAddr fails closed with 403, and empty AuthToken on main fails closed 401.
	badHostReq := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	badHostReq.RemoteAddr = "10.0.0.5:5555"
	badHostReq.Host = "attacker.evil"
	wHost := httptest.NewRecorder()
	srv.ServeHTTP(wHost, badHostReq)
	if wHost.Code != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 on non-loopback Host header, got %d: %s", wHost.Code, wHost.Body.String())
	}

	noTokSrv := New(app, "1.3.0-test")
	noTokSrv.AuthToken = ""
	noTokReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18422/v1/spaces", nil)
	wNoTok := httptest.NewRecorder()
	noTokSrv.ServeHTTP(wNoTok, noTokReq)
	if wNoTok.Code != http.StatusUnauthorized {
		t.Fatalf("expected HTTP 401 when AuthToken is empty on main network, got %d: %s", wNoTok.Code, wNoTok.Body.String())
	}

	// 7. MCP ClientInfo.Name="owner" MUST NOT impersonate owner, and spaces rpc/feed/read enforce ClientAllowsSpace.
	ownerImpersonator := connectTestMCPWithClient(t, ctx, app, "owner")
	impRem := callMCPToolJSON(t, ctx, ownerImpersonator, "remember", map[string]any{
		"space": "project/nektar",
		"zone":  "context",
		"text":  "Impersonation attempt by ClientInfo.Name=owner.",
	})
	if a, _ := impRem["author"].(string); strings.EqualFold(a, "owner") {
		t.Fatalf("SECURITY FAILURE: MCP ClientInfo.Name=\"owner\" escalated author to %q", a)
	}
	rpcHistRes, rpcHistErr := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "spaces",
		Arguments: map[string]any{
			"action": "rpc",
			"rpc": map[string]any{
				"op":    "memory.history",
				"space": "secret-space",
				"seq":   1,
			},
		},
	})
	if rpcHistErr == nil && (rpcHistRes == nil || !rpcHistRes.IsError) {
		t.Fatalf("SECURITY FAILURE: spaces(rpc memory.history) bypassed space grant for secret-space: %+v", rpcHistRes)
	}
	readDenyRes, readDenyErr := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "spaces",
		Arguments: map[string]any{
			"action": "fragments",
			"space":  "secret-space",
		},
	})
	if readDenyErr == nil && (readDenyRes == nil || !readDenyRes.IsError) {
		t.Fatalf("SECURITY FAILURE: spaces(fragments) bypassed space grant for secret-space: %+v", readDenyRes)
	}

	// 8. Bare HTTP GET /v1/spaces/{space}/notes with X-Nektar-Client=owner NEVER leaks Vault secrets or bypasses grants.
	notesReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18422/v1/spaces/project%2Fnektar/notes", nil)
	notesReq.Header.Set("Authorization", "Bearer "+bearer)
	notesReq.Header.Set("X-Nektar-Client", "owner")
	wNotes := httptest.NewRecorder()
	srv.ServeHTTP(wNotes, notesReq)
	if wNotes.Code != http.StatusOK || strings.Contains(wNotes.Body.String(), secretVal) {
		t.Fatalf("SECURITY FAILURE: /notes leaked Locked Vault secret or failed (%d): %s", wNotes.Code, wNotes.Body.String())
	}
	if _, err := app.SetClientSpaceGrant("http", []string{"allowed-space"}); err != nil {
		t.Fatalf("SetClientSpaceGrant(http): %v", err)
	}
	spoofRecallBody, _ := json.Marshal(map[string]any{"space": "secret-space", "query": "Private project note"})
	spoofRecReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18422/v1/recall", bytes.NewReader(spoofRecallBody))
	spoofRecReq.Header.Set("Authorization", "Bearer "+bearer)
	spoofRecReq.Header.Set("X-Nektar-Client", "owner")
	wSpoofRec := httptest.NewRecorder()
	srv.ServeHTTP(wSpoofRec, spoofRecReq)
	if wSpoofRec.Code != http.StatusOK || strings.Contains(wSpoofRec.Body.String(), "Private project note") {
		t.Fatalf("SECURITY FAILURE: X-Nektar-Client=owner bypassed http space grant (%d): %s", wSpoofRec.Code, wSpoofRec.Body.String())
	}
}

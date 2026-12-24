package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

func TestRuledOutHTTPUntrustedGateRejectAndMCPParity(t *testing.T) {
	app, ts, sess := openTestUXServer(t)

	// Seed a discarded session attempt so hygiene(ruled_out_candidates) returns it.
	if uErr := app.Index.UpsertSessionCapsule(context.Background(), memindex.SessionCapsule{
		SessionID:         "sess-dead-1",
		Client:            "claude",
		Space:             "proj",
		PromptGoal:        "speed up billing",
		DiscardedAttempts: []string{"Try Redis caching"},
	}); uErr != nil {
		t.Fatalf("UpsertSessionCapsule: %v", uErr)
	}

	// 1. Untrusted caller trying enforceGate=true must fail closed with 403.
	body, _ := json.Marshal(map[string]any{
		"clientId": "web", "rejected": "rm -rf", "reason": "bad", "enforceGate": true,
	})
	resp1, err := http.Post(ts.URL+"/v1/spaces/proj/ruled-out", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST untrusted ruled-out: %v", err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted enforceGate, got %d", resp1.StatusCode)
	}

	// 2. Owner save works and GET returns hookLines.
	okBody, _ := json.Marshal(map[string]any{
		"rejected": "Redis cache", "reason": "broke billing", "useInstead": "SQLite",
	})
	resp2, err := http.Post(ts.URL+"/v1/spaces/proj/ruled-out", "application/json", bytes.NewReader(okBody))
	if err != nil {
		t.Fatalf("POST owner ruled-out: %v", err)
	}
	if resp2.StatusCode != http.StatusOK {
		var errBody bytes.Buffer
		_, _ = errBody.ReadFrom(resp2.Body)
		_ = resp2.Body.Close()
		t.Fatalf("expected 200 saving Ruled Out, got %d: %s", resp2.StatusCode, errBody.String())
	}
	_ = resp2.Body.Close()

	resp3, err := http.Get(ts.URL + "/v1/spaces/proj/ruled-out?q=redis")
	if err != nil {
		t.Fatalf("GET ruled-out: %v", err)
	}
	defer func() { _ = resp3.Body.Close() }()
	var got struct {
		Count     int      `json:"count"`
		HookLines []string `json:"hookLines"`
	}
	if err := json.NewDecoder(resp3.Body).Decode(&got); err != nil {
		t.Fatalf("decode GET ruled-out: %v", err)
	}
	if resp3.StatusCode != http.StatusOK || got.Count != 1 || len(got.HookLines) == 0 || !strings.Contains(got.HookLines[0], "Redis cache") {
		t.Fatalf("unexpected GET ruled-out (%d): %+v", resp3.StatusCode, got)
	}

	// 3. MCP parity with zero new top-level tools (standalone nektar-memory exposes the same 7 tools).
	tools, err := sess.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	var names []string
	for _, tl := range tools.Tools {
		names = append(names, tl.Name)
	}
	if len(tools.Tools) != 7 {
		t.Fatalf("expected zero new top-level MCP tools (7 standalone), got %d: %v", len(tools.Tools), names)
	}

	rOut, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "remember",
		Arguments: map[string]any{
			"space": "proj", "exclude": true, "text": "GraphQL proxy", "excludeReason": "too slow",
		},
	})
	if err != nil || rOut.IsError {
		rawR, _ := json.Marshal(rOut.Content)
		t.Fatalf("MCP remember exclude failed: err=%v content=%s", err, string(rawR))
	}
	qOut, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "recall",
		Arguments: map[string]any{"space": "proj", "ruledOutOnly": true, "query": "graphql"},
	})
	if err != nil || qOut.IsError {
		t.Fatalf("MCP recall ruledOutOnly failed: err=%v out=%+v", err, qOut)
	}
	rawQ, _ := json.Marshal(qOut.Content)
	if !strings.Contains(string(rawQ), "GraphQL proxy") {
		t.Fatalf("expected GraphQL proxy in recall ruledOutOnly, got %s", string(rawQ))
	}
	hOut, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "hygiene",
		Arguments: map[string]any{"action": "ruled_out_candidates", "space": "proj"},
	})
	if err != nil || hOut.IsError {
		t.Fatalf("MCP hygiene ruled_out_candidates failed: err=%v out=%+v", err, hOut)
	}
	rawH, _ := json.Marshal(hOut.Content)
	if !strings.Contains(string(rawH), "Try Redis caching") {
		t.Fatalf("expected session candidate in hygiene output, got %s", string(rawH))
	}
}

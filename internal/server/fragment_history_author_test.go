package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-memory/internal/service"
	"github.com/kryptokrates/nektar-memory/internal/uisurface"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func connectTestMCPWithClient(t *testing.T, ctx context.Context, app *service.App, clientID string) *mcp.ClientSession {
	t.Helper()
	srv := NewMCPServerForClient(app, "1.3.0-test", clientID)
	t1, t2 := mcp.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, t1, nil)
	if err != nil {
		t.Fatalf("server connect (%s): %v", clientID, err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	c := mcp.NewClient(&mcp.Implementation{Name: clientID, Version: "1.0.0"}, nil)
	cs, err := c.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatalf("client connect (%s): %v", clientID, err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func TestFragmentAuthorVersionAndReadOnlyHistoryMCPAndRPC(t *testing.T) {
	ctx := context.Background()
	app, err := service.Open(ctx, service.Config{Network: "memory"})
	if err != nil {
		t.Fatalf("service.Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	// 1. Hermes saves v1 via MCP remember.
	hermesCS := connectTestMCPWithClient(t, ctx, app, "hermes")
	r1 := callMCPToolJSON(t, ctx, hermesCS, "remember", map[string]any{
		"space": "alpen",
		"zone":  "context",
		"text":  "Settlement SLA is 24 hours.",
	})
	seq1 := int64(r1["seq"].(float64))

	// 2. Claude Code supersedes into v2 via MCP remember.
	claudeCS := connectTestMCPWithClient(t, ctx, app, "claude-code")
	r2 := callMCPToolJSON(t, ctx, claudeCS, "remember", map[string]any{
		"space":      "alpen",
		"zone":       "context",
		"text":       "Settlement SLA is 4 hours.\nNotify primary ops.",
		"supersedes": seq1,
	})
	seq2 := int64(r2["seq"].(float64))

	// 3. Human in Obsidian edits via parameterless POST /v1/rpc into v3.
	srv := New(app, "1.3.0-test")

	// Verify CORS preflight allows X-Nektar-Client for app://obsidian.md.
	preReq := httptest.NewRequest(http.MethodOptions, "/v1/rpc", nil)
	preReq.Header.Set("Origin", "app://obsidian.md")
	preReq.Header.Set("Access-Control-Request-Method", "POST")
	preReq.Header.Set("Access-Control-Request-Headers", "content-type,x-nektar-csrf,x-nektar-client")
	preRec := httptest.NewRecorder()
	srv.ServeHTTP(preRec, preReq)
	if allowHdrs := preRec.Header().Get("Access-Control-Allow-Headers"); !strings.Contains(strings.ToLower(allowHdrs), "x-nektar-client") {
		t.Fatalf("CORS preflight missing X-Nektar-Client in %q", allowHdrs)
	}

	editBody := `{"op":"memory.edit","space":"alpen","seq":` + jsonNumber(seq2) + `,"text":"Settlement SLA is 2 hours.\nNotify primary ops and billing."}`
	editReq := httptest.NewRequest(http.MethodPost, "/v1/rpc", strings.NewReader(editBody))
	editReq.Header.Set("Origin", "app://obsidian.md")
	editReq.Header.Set("Content-Type", "application/json")
	editReq.Header.Set("X-Nektar-CSRF", "1")
	editReq.Header.Set("X-Nektar-Client", "owner:obsidian")
	editRec := httptest.NewRecorder()
	srv.ServeHTTP(editRec, editReq)
	if editRec.Code != http.StatusOK {
		t.Fatalf("RPC memory.edit status=%d body=%s", editRec.Code, editRec.Body.String())
	}

	// 4. Recall returns author, authorLabel, version=3, hasHistory=true, isHumanTruth=true.
	recRes := callMCPToolJSON(t, ctx, hermesCS, "recall", map[string]any{
		"space": "alpen",
		"query": "Settlement SLA",
	})
	notes, _ := recRes["notes"].([]any)
	if len(notes) == 0 {
		t.Fatalf("expected recall hit, got %+v", recRes)
	}
	hit := notes[0].(map[string]any)
	if hit["author"] != "owner:obsidian" || hit["authorLabel"] != "You (Obsidian)" {
		t.Fatalf("recall author mismatch: got %+v", hit)
	}
	if int(hit["version"].(float64)) != 3 || hit["hasHistory"] != true || hit["isHumanTruth"] != true {
		t.Fatalf("recall version/history/human mismatch: got %+v", hit)
	}
	seq3 := int64(hit["seq"].(float64))

	// 5. spaces(action="history") returns read-only v1..v3 chain with authors & diffs.
	histRaw, histErr := hermesCS.CallTool(ctx, &mcp.CallToolParams{
		Name: "spaces",
		Arguments: map[string]any{
			"action": "history",
			"space":  "alpen",
			"seq":    seq3,
		},
	})
	if histErr != nil {
		t.Fatalf("MCP CallTool(spaces history) err: %v", histErr)
	}
	if histRaw.IsError {
		msg := ""
		if len(histRaw.Content) > 0 {
			if tc, ok := histRaw.Content[0].(*mcp.TextContent); ok {
				msg = tc.Text
			}
		}
		t.Fatalf("MCP CallTool(spaces history) tool error: %s", msg)
	}
	var histRes map[string]any
	if err := json.Unmarshal([]byte(histRaw.Content[0].(*mcp.TextContent).Text), &histRes); err != nil {
		t.Fatalf("decode spaces history: %v", err)
	}
	if histRes["readOnly"] != true || int(histRes["currentVersion"].(float64)) != 3 {
		t.Fatalf("spaces(history) header mismatch: %+v", histRes)
	}
	vers, _ := histRes["versions"].([]any)
	histAlias, _ := histRes["history"].([]any)
	if len(vers) != 3 || len(histAlias) != 3 {
		t.Fatalf("expected 3 versions + history alias, got %d/%d", len(vers), len(histAlias))
	}
	v1 := vers[0].(map[string]any)
	v2 := vers[1].(map[string]any)
	v3 := vers[2].(map[string]any)
	if v1["authorLabel"] != "Hermes" || v2["authorLabel"] != "Claude Code" || v3["authorLabel"] != "You (Obsidian)" {
		t.Fatalf("version author chain mismatch: v1=%v v2=%v v3=%v", v1["authorLabel"], v2["authorLabel"], v3["authorLabel"])
	}
	if diffs, _ := v3["diffLines"].([]any); len(diffs) == 0 {
		t.Fatalf("expected non-empty diffLines on v3: %+v", v3)
	}

	// 6. spaces(action="explore") includes authorLabel + version.
	expRaw, expErr := hermesCS.CallTool(ctx, &mcp.CallToolParams{
		Name: "spaces",
		Arguments: map[string]any{
			"action": "explore",
			"space":  "alpen",
			"seq":    seq3,
		},
	})
	if expErr != nil {
		t.Fatalf("MCP CallTool(spaces explore) err: %v", expErr)
	}
	if expRaw.IsError {
		msg := ""
		if len(expRaw.Content) > 0 {
			if tc, ok := expRaw.Content[0].(*mcp.TextContent); ok {
				msg = tc.Text
			}
		}
		t.Fatalf("MCP CallTool(spaces explore) tool error: %s", msg)
	}
	var expRes map[string]any
	if err := json.Unmarshal([]byte(expRaw.Content[0].(*mcp.TextContent).Text), &expRes); err != nil {
		t.Fatalf("decode spaces explore: %v", err)
	}
	root := expRes["root"].(map[string]any)
	if root["authorLabel"] != "You (Obsidian)" || int(root["version"].(float64)) != 3 {
		t.Fatalf("explore root author/version mismatch: %+v", root)
	}

	// 7. HTTP /v1/rpc memory.feed returns author, authorLabel, version=3 on MemoryCard + A2UI model.
	feedReq := httptest.NewRequest(http.MethodPost, "/v1/rpc", strings.NewReader(`{"op":"memory.feed","space":"alpen"}`))
	feedReq.Header.Set("Origin", "app://obsidian.md")
	feedReq.Header.Set("Content-Type", "application/json")
	feedReq.Header.Set("X-Nektar-CSRF", "1")
	feedRec := httptest.NewRecorder()
	srv.ServeHTTP(feedRec, feedReq)
	var feedEnv struct {
		OK     bool                       `json:"ok"`
		Result uisurface.MemoryFeedResult `json:"result"`
	}
	if err := json.Unmarshal(feedRec.Body.Bytes(), &feedEnv); err != nil || !feedEnv.OK || len(feedEnv.Result.Items) == 0 {
		t.Fatalf("rpc memory.feed decode failed: %v body=%s", err, feedRec.Body.String())
	}
	card := feedEnv.Result.Items[0]
	if card.AuthorLabel != "You (Obsidian)" || card.Version != 3 || !card.HasHistory {
		t.Fatalf("MemoryCard author/version mismatch: %+v", card)
	}
}

func jsonNumber(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

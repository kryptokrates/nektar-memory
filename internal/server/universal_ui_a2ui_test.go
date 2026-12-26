package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/service"
	"github.com/kryptokrates/nektar-memory/internal/uisurface"
)

func postRPCJSON(t *testing.T, url, bearer string, cookies []*http.Cookie, origin string, body map[string]any) (int, map[string]any, []*http.Cookie) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Nektar-CSRF", "1")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
		req.Header.Set("Sec-Fetch-Site", "same-site")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBytes, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(respBytes, &out)
	return resp.StatusCode, out, resp.Cookies()
}

func TestUniversalUIRPCA2UIAndOneWordZones(t *testing.T) {
	ctx := context.Background()
	app, err := service.Open(ctx, service.Config{
		Network: "main", // enforces auto-generated bearer token
		DataDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("service.Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	srv := New(app, "1.3.0-test")
	if srv.AuthToken == "" {
		t.Fatal("expected non-empty AuthToken on main network")
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1. Seed memories across 3 Spaces (including slash space "project/nektar") + 1 Vault secret.
	for _, seed := range []map[string]any{
		{"op": "memory.add", "space": "project/nektar", "zone": "context", "text": "::DECIDE{key:cache|choice:sqlite_wal}\nInitial cache note."},
		{"op": "memory.add", "space": "personal", "zone": "public", "text": "Prefer concise commit messages."},
		{"op": "memory.add", "space": "ops", "zone": "working_memory", "text": "Legacy working_memory alias maps cleanly to Context."},
	} {
		code, out, _ := postRPCJSON(t, ts.URL+"/v1/rpc", srv.AuthToken, nil, "", seed)
		if code != http.StatusOK || out["ok"] != true {
			t.Fatalf("seed %+v failed: code=%d out=%+v", seed, code, out)
		}
	}

	dynSecret := "sk_" + "live_" + "9876543210abcdefghijklmnop"
	codeV, outV, _ := postRPCJSON(t, ts.URL+"/v1/rpc", srv.AuthToken, nil, "", map[string]any{
		"op":    "vault.add",
		"space": "project/nektar",
		"name":  "stripe_api_key",
		"value": dynSecret,
	})
	if codeV != http.StatusOK || outV["ok"] != true {
		t.Fatalf("vault.add failed: code=%d out=%+v", codeV, outV)
	}

	// 2. Unified All-Spaces feed via parameterless POST /v1/rpc excludes Vault secrets completely!
	codeFeed, rawFeedEnv, _ := postRPCJSON(t, ts.URL+"/v1/rpc", srv.AuthToken, nil, "", map[string]any{"op": "memory.feed"})
	if codeFeed != http.StatusOK {
		t.Fatalf("memory.feed HTTP %d: %+v", codeFeed, rawFeedEnv)
	}
	rawBytes, _ := json.Marshal(rawFeedEnv)
	if strings.Contains(string(rawBytes), dynSecret) {
		t.Fatalf("SECURITY LEAK: Vault secret value leaked into memory.feed: %s", string(rawBytes))
	}
	var feedWrap struct {
		Result uisurface.MemoryFeedResult `json:"result"`
	}
	if err := json.Unmarshal(rawBytes, &feedWrap); err != nil {
		t.Fatalf("decode feedWrap: %v", err)
	}
	if len(feedWrap.Result.Items) != 3 || feedWrap.Result.ContextTotal != 2 || feedWrap.Result.PublicTotal != 1 || feedWrap.Result.VaultTotal != 1 {
		t.Fatalf("unexpected cross-space counts: items=%d ctx=%d pub=%d vault=%d",
			len(feedWrap.Result.Items), feedWrap.Result.ContextTotal, feedWrap.Result.PublicTotal, feedWrap.Result.VaultTotal)
	}

	// 3. Human inline edit collapses v1 -> v2 in feed, preserves history, and blocks silent AI overwrite!
	var targetCard uisurface.MemoryCard
	for _, it := range feedWrap.Result.Items {
		if it.Space == "project/nektar" {
			targetCard = it
			break
		}
	}
	codeEdit, editOut, _ := postRPCJSON(t, ts.URL+"/v1/rpc", srv.AuthToken, nil, "", map[string]any{
		"op":    "memory.edit",
		"space": "project/nektar",
		"seq":   targetCard.Seq,
		"text":  "::DECIDE{key:cache|choice:pure_go_wal}\nUpdated by human.",
	})
	if codeEdit != http.StatusOK || editOut["ok"] != true {
		t.Fatalf("memory.edit failed: code=%d out=%+v", codeEdit, editOut)
	}
	// AI agent ("claude") MUST NOT be able to supersede or contradict the human-edited fragment!
	newSeq := int64(editOut["result"].(map[string]any)["seq"].(float64))
	if _, sErr := app.Supersede(ctx, "claude", "project/nektar", newSeq, "AI tries to overwrite human", "agent"); sErr == nil {
		t.Fatal("SECURITY REGRESSION: AI agent silently overwrote human-edited memory!")
	}
	if _, cErr := app.Remember(ctx, "claude", memengine.RememberInput{
		Shard: "project/nektar", Text: "::DECIDE{key:cache|choice:redis_cloud}\n", Level: memengine.DefaultPrivateNoteLevel,
	}); cErr == nil {
		t.Fatal("SECURITY REGRESSION: AI agent contradicted human-edited ::DECIDE memory!")
	}

	// Verify feed still has 3 items (v1 collapsed into v2) and history returns 2 versions!
	_, feedAfterRaw, _ := postRPCJSON(t, ts.URL+"/v1/rpc", srv.AuthToken, nil, "", map[string]any{"op": "memory.feed", "space": "project/nektar"})
	bAfter, _ := json.Marshal(feedAfterRaw["result"])
	var feedAfter uisurface.MemoryFeedResult
	_ = json.Unmarshal(bAfter, &feedAfter)
	if len(feedAfter.Items) != 1 || feedAfter.Items[0].Version != 2 || !feedAfter.Items[0].IsHumanTruth {
		t.Fatalf("expected 1 collapsed v2 HumanTruth card, got %+v", feedAfter.Items)
	}
	codeHist, histOut, _ := postRPCJSON(t, ts.URL+"/v1/rpc", srv.AuthToken, nil, "", map[string]any{
		"op": "memory.history", "space": "project/nektar", "seq": newSeq,
	})
	if codeHist != http.StatusOK || len(histOut["result"].(map[string]any)["versions"].([]any)) != 2 {
		t.Fatalf("expected 2 version history nodes, got %+v", histOut)
	}

	// 4. Deterministic Context -> Public secret gate blocks secret-bearing note and allows clean note!
	// Write a raw Context note via Engine (bypassing auto-harvest so raw token sits in Context) to test the gate directly.
	rawSecretNote, err := app.Engine.Remember(ctx, memengine.RememberInput{
		Shard: "ops", Level: memengine.DefaultPrivateNoteLevel, Text: "Token is " + dynSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	codePubFail, pubFailOut, _ := postRPCJSON(t, ts.URL+"/v1/rpc", srv.AuthToken, nil, "", map[string]any{
		"op": "memory.set_zone", "space": "ops", "seq": rawSecretNote.Seq, "zone": "public",
	})
	if codePubFail == http.StatusOK {
		t.Fatalf("SECURITY FAILURE: Context -> Public allowed note containing raw secret! %+v", pubFailOut)
	}
	codePubOK, pubOKOut, _ := postRPCJSON(t, ts.URL+"/v1/rpc", srv.AuthToken, nil, "", map[string]any{
		"op": "memory.set_zone", "space": "project/nektar", "seq": newSeq, "zone": "public",
	})
	if codePubOK != http.StatusOK || pubOKOut["ok"] != true {
		t.Fatalf("expected clean Context -> Public switch to succeed, got %d %+v", codePubOK, pubOKOut)
	}

	// 5. Vault list hides value, canonicalizes slash Space ("project/nektar"), keeps fresh doors non-stale,
	// links [!LOCK] spans back to parent Memory notes with readable titles, and exposes secret-free vault.history!
	pinV1 := "PIN_" + "LOCK_" + "4412_ALPHA"
	pinV2 := "PIN_" + "LOCK_" + "8899_ROTATED"
	codeLockParent, lockParentOut, _ := postRPCJSON(t, ts.URL+"/v1/rpc", srv.AuthToken, nil, "", map[string]any{
		"op":    "memory.add",
		"space": "project/nektar",
		"zone":  "context",
		"text":  "Passkey disaster recovery guide.\n\n> [!LOCK]\n> " + pinV1,
	})
	if codeLockParent != http.StatusOK || lockParentOut["ok"] != true {
		t.Fatalf("memory.add with [!LOCK] failed: %d %+v", codeLockParent, lockParentOut)
	}
	parentSeq := int64(lockParentOut["result"].(map[string]any)["seq"].(float64))

	_, vListOut, _ := postRPCJSON(t, ts.URL+"/v1/rpc", srv.AuthToken, nil, "", map[string]any{"op": "vault.list", "space": "project/nektar"})
	vListBytes, _ := json.Marshal(vListOut)
	if strings.Contains(string(vListBytes), dynSecret) || strings.Contains(string(vListBytes), pinV1) || !strings.Contains(string(vListBytes), "bsecret://") {
		t.Fatalf("vault.list must hide secrets and expose safe bsecret:// handle: %s", string(vListBytes))
	}
	var vWrap struct {
		Result uisurface.VaultListResult `json:"result"`
	}
	if err := json.Unmarshal(vListBytes, &vWrap); err != nil {
		t.Fatalf("decode VaultListResult: %v", err)
	}
	var foundDoor, foundLock *uisurface.VaultSecretItem
	for i := range vWrap.Result.Items {
		it := &vWrap.Result.Items[i]
		if it.Space != "project/nektar" {
			t.Fatalf("expected canonical slash space project/nektar (not sanitized shard), got %q on %+v", it.Space, *it)
		}
		if it.Kind == "door" && strings.EqualFold(it.Name, "stripe_api_key") {
			foundDoor = it
		} else if it.Kind == "lock" {
			foundLock = it
		}
	}
	if foundDoor == nil || foundDoor.Stale || foundDoor.Version != 1 || foundDoor.Epoch < 1 {
		t.Fatalf("expected fresh non-stale v1 door in project/nektar, got %+v", foundDoor)
	}
	codeDoorHist, doorHistOut, _ := postRPCJSON(t, ts.URL+"/v1/rpc", srv.AuthToken, nil, "", map[string]any{
		"op": "vault.history", "kind": "door", "space": "project/nektar", "name": "stripe_api_key",
	})
	doorHistBytes, _ := json.Marshal(doorHistOut)
	if codeDoorHist != http.StatusOK || strings.Contains(string(doorHistBytes), dynSecret) {
		t.Fatalf("vault.history on door failed or leaked secret: code=%d body=%s", codeDoorHist, string(doorHistBytes))
	}
	if foundLock == nil || strings.Contains(foundLock.Title, "#__lock_") || len(foundLock.LinkedMemories) == 0 || foundLock.LinkedMemories[0].Seq != parentSeq {
		t.Fatalf("expected [!LOCK] item to carry readable title and link back to parent #%d, got %+v", parentSeq, foundLock)
	}

	codeRotLock, rotLockOut, _ := postRPCJSON(t, ts.URL+"/v1/rpc", srv.AuthToken, nil, "", map[string]any{
		"op": "vault.rotate", "kind": "lock", "space": "project/nektar", "seq": foundLock.Seq, "value": pinV2,
	})
	if codeRotLock != http.StatusOK || rotLockOut["ok"] != true {
		t.Fatalf("vault.rotate on [!LOCK] item failed: %d %+v", codeRotLock, rotLockOut)
	}
	rotLockSeq := int64(rotLockOut["result"].(map[string]any)["seq"].(float64))

	codeVHist, vHistOut, _ := postRPCJSON(t, ts.URL+"/v1/rpc", srv.AuthToken, nil, "", map[string]any{
		"op": "vault.history", "kind": "lock", "space": "project/nektar", "seq": rotLockSeq,
	})
	vHistBytes, _ := json.Marshal(vHistOut)
	if codeVHist != http.StatusOK || strings.Contains(string(vHistBytes), pinV1) || strings.Contains(string(vHistBytes), pinV2) {
		t.Fatalf("vault.history failed or leaked plaintext: code=%d body=%s", codeVHist, string(vHistBytes))
	}
	var vhWrap struct {
		Result uisurface.VaultHistoryResult `json:"result"`
	}
	if err := json.Unmarshal(vHistBytes, &vhWrap); err != nil || len(vhWrap.Result.Versions) != 2 || vhWrap.Result.CurrentVersion != 2 {
		t.Fatalf("expected 2 secret-free Vault history versions (v1 -> v2), err=%v body=%s", err, string(vHistBytes))
	}

	codeRev, revOut, _ := postRPCJSON(t, ts.URL+"/v1/rpc", srv.AuthToken, nil, "", map[string]any{
		"op": "vault.reveal", "kind": "door", "space": "project/nektar", "name": "stripe_api_key",
	})
	if codeRev != http.StatusOK || revOut["result"].(map[string]any)["value"] != dynSecret {
		t.Fatalf("vault.reveal failed: code=%d out=%+v", codeRev, revOut)
	}
	codeShred, _, _ := postRPCJSON(t, ts.URL+"/v1/rpc", srv.AuthToken, nil, "", map[string]any{
		"op": "vault.shred", "kind": "door", "space": "project/nektar", "name": "stripe_api_key",
	})
	if codeShred != http.StatusOK {
		t.Fatalf("vault.shred failed: code=%d", codeShred)
	}

	// 6. Dual-Mode A2UI v1.0 (a2ui://) + MCP Apps (ui://) resources and `{}` entrypoint on `spaces`.
	mcpCli := mcp.NewClient(&mcp.Implementation{Name: "test-host", Version: "1.0.0"}, nil)
	sess, err := mcpCli.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   ts.URL + "/mcp",
		HTTPClient: &http.Client{Transport: bearerRoundTripper{tok: srv.AuthToken}},
	}, nil)
	if err != nil {
		t.Fatalf("MCP connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	resA2UI, err := sess.ReadResource(ctx, &mcp.ReadResourceParams{URI: uisurface.A2UIMemoryURI})
	if err != nil || len(resA2UI.Contents) == 0 || resA2UI.Contents[0].MIMEType != "application/a2ui+json" ||
		!strings.Contains(resA2UI.Contents[0].Text, `"createSurface"`) {
		t.Fatalf("invalid a2ui://nektar/memory resource: err=%v res=%+v", err, resA2UI)
	}
	resApp, err := sess.ReadResource(ctx, &mcp.ReadResourceParams{URI: uisurface.MCPAppURI})
	if err != nil || len(resApp.Contents) == 0 || resApp.Contents[0].MIMEType != "text/html;profile=mcp-app" ||
		!strings.Contains(resApp.Contents[0].Text, "ui/initialize") {
		t.Fatalf("invalid ui://nektar/memory resource: err=%v res=%+v", err, resApp)
	}
	// Empty `{}` call on `spaces` (MCP App entrypoint behavior) returns structuredContent + EmbeddedResource A2UI updateDataModel!
	emptyCall, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "spaces", Arguments: map[string]any{}})
	if err != nil || emptyCall.IsError || emptyCall.StructuredContent == nil || len(emptyCall.Content) < 2 {
		t.Fatalf("spaces({}) entrypoint failed: err=%v res=%+v", err, emptyCall)
	}
	// Non-owner MCP agent MUST fail closed when probing vault.history!
	mcpVaultHist, vhErr := sess.CallTool(ctx, &mcp.CallToolParams{
		Name: "spaces",
		Arguments: map[string]any{
			"action": "rpc",
			"rpc":    map[string]any{"op": "vault.history", "kind": "lock", "space": "project/nektar", "seq": rotLockSeq},
		},
	})
	if vhErr == nil && (mcpVaultHist == nil || !mcpVaultHist.IsError) {
		t.Fatalf("SECURITY REGRESSION: MCP agent accessed vault.history! %+v", mcpVaultHist)
	}

	// 7. Custom Web App pairing without URL tokens: untrusted origin -> 403; paired origin -> HttpOnly cookie -> 200!
	badCode, _, _ := postRPCJSON(t, ts.URL+"/v1/session/pair", "", nil, "https://evil.attacker.invalid", map[string]any{
		"origin": "https://evil.attacker.invalid", "pairCode": "000000",
	})
	if badCode != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted origin pairing, got %d", badCode)
	}
	allowCode, allowOut, _ := postRPCJSON(t, ts.URL+"/v1/session/allow-origin", srv.AuthToken, nil, "", map[string]any{
		"origin": "http://localhost:3123",
	})
	if allowCode != http.StatusOK {
		t.Fatalf("allow-origin failed: %d %+v", allowCode, allowOut)
	}
	pairCode := allowOut["pairCode"].(string)
	pCode, _, cookies := postRPCJSON(t, ts.URL+"/v1/session/pair", "", nil, "http://localhost:3123", map[string]any{
		"origin": "http://localhost:3123", "pairCode": pairCode,
	})
	if pCode != http.StatusOK || len(cookies) == 0 || !cookies[0].HttpOnly {
		t.Fatalf("expected HttpOnly session cookie on pair, got code=%d cookies=%+v", pCode, cookies)
	}
	cookieFeedCode, cookieFeedOut, _ := postRPCJSON(t, ts.URL+"/v1/rpc", "", cookies, "http://localhost:3123", map[string]any{
		"op": "memory.feed",
	})
	if cookieFeedCode != http.StatusOK || cookieFeedOut["ok"] != true {
		t.Fatalf("expected paired Web App cookie RPC to succeed without URL token, got %d %+v", cookieFeedCode, cookieFeedOut)
	}
}

type bearerRoundTripper struct{ tok string }

func (b bearerRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	clone.Header.Set("Authorization", "Bearer "+b.tok)
	return http.DefaultTransport.RoundTrip(clone)
}

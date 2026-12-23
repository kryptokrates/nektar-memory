package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func callMCPToolJSON(t *testing.T, ctx context.Context, cli *mcp.ClientSession, name string, args map[string]any) map[string]any {
	t.Helper()
	res, err := cli.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("MCP CallTool(%s) failed: %v", name, err)
	}
	if res.IsError {
		t.Fatalf("MCP CallTool(%s) returned tool error: %+v", name, res.Content)
	}
	if len(res.Content) == 0 {
		t.Fatalf("MCP CallTool(%s) returned empty content", name)
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("MCP CallTool(%s) unexpected content type %T", name, res.Content[0])
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(tc.Text), &out); err != nil {
		t.Fatalf("MCP CallTool(%s) invalid JSON %q: %v", name, tc.Text, err)
	}
	return out
}

func TestMCPGitMECEBranchIsolationDiffMergeResolveTagAndLoopBreaker(t *testing.T) {
	ctx := context.Background()

	var judgeVerifyHits atomic.Int32
	mockJudge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/verify/") {
			judgeVerifyHits.Add(1)
			if r.Header.Get(judgebridge.HeaderNoCompanionForward) != "1" {
				t.Errorf("expected %s=1 on VerifyRemote hop", judgebridge.HeaderNoCompanionForward)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":false,"verdict":"red","reason":"receipt not found"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"version":"0.7.0","network":"memory"}`))
	}))
	defer mockJudge.Close()

	app, err := service.Open(ctx, service.Config{
		Network:          "memory",
		DataDir:          t.TempDir(),
		JudgeURL:         mockJudge.URL,
		JudgeBearerToken: "test-judge-tok",
	})
	if err != nil {
		t.Fatalf("open service: %v", err)
	}
	defer func() { _ = app.Close() }()

	srv := New(app, "0.1.0-test")
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// Connect an official MCP Go SDK client over in-memory transport.
	mcpSrv := NewMCPServer(app, "0.1.0-test")
	tClient, tServer := mcp.NewInMemoryTransports()
	srvSess, err := mcpSrv.Connect(ctx, tServer, nil)
	if err != nil {
		t.Fatalf("mcp server connect: %v", err)
	}
	defer srvSess.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "mece-test", Version: "0.1"}, nil)
	cliSess, err := client.Connect(ctx, tClient, nil)
	if err != nil {
		t.Fatalf("mcp client connect: %v", err)
	}
	defer cliSess.Close()

	const space = "mece-trip"

	// 1. Baseline commit on main.
	r1 := callMCPToolJSON(t, ctx, cliSess, "remember", map[string]any{
		"memory": space,
		"path":   "plan.md",
		"text":   "Budget: 2000 CHF\nDining limit: 500 CHF\n",
	})
	seq1 := int64(r1["seq"].(float64))

	// 2. Branch using `from`!
	brRes := callMCPToolJSON(t, ctx, cliSess, "spaces", map[string]any{
		"action": "branch",
		"memory": space,
		"branch": "luxury-draft",
		"from":   "main",
	})
	if brRes["ok"] != true || brRes["branch"] != "luxury-draft" {
		t.Fatalf("unexpected branch result: %+v", brRes)
	}

	// 3. Edit luxury-draft WITH supersedes=seq1 — main FTS5 recall MUST NOT leak 1200 CHF!
	callMCPToolJSON(t, ctx, cliSess, "remember", map[string]any{
		"memory":     space,
		"branch":     "luxury-draft",
		"path":       "plan.md",
		"text":       "Budget: 2000 CHF\nDining limit: 1200 CHF\nSpa day: 350 CHF\n",
		"supersedes": seq1,
	})
	recMain := callMCPToolJSON(t, ctx, cliSess, "recall", map[string]any{
		"memory": space,
		"branch": "main",
		"query":  "Dining limit",
	})
	rawMain, _ := json.Marshal(recMain)
	if !strings.Contains(string(rawMain), "500 CHF") || strings.Contains(string(rawMain), "1200 CHF") {
		t.Fatalf("FTS5 recall(branch=main) leaked side-branch content: %s", string(rawMain))
	}

	// 4. Exact file read + readable unified text diff!
	readMain := callMCPToolJSON(t, ctx, cliSess, "spaces", map[string]any{
		"action": "read",
		"memory": space,
		"branch": "main",
		"path":   "plan.md",
	})
	if !strings.Contains(readMain["text"].(string), "500 CHF") {
		t.Fatalf("read main plan.md unexpected: %+v", readMain)
	}
	diffOut := callMCPToolJSON(t, ctx, cliSess, "spaces", map[string]any{
		"action": "diff",
		"memory": space,
		"from":   "main",
		"to":     "luxury-draft",
	})
	diffJSON, _ := json.Marshal(diffOut)
	if !strings.Contains(string(diffJSON), "-Dining limit: 500 CHF") || !strings.Contains(string(diffJSON), "+Dining limit: 1200 CHF") {
		t.Fatalf("expected readable unified diffText in diff output, got: %s", string(diffJSON))
	}

	// 5. Competing edits -> structured 3-way conflict -> resolve via strategy="theirs".
	callMCPToolJSON(t, ctx, cliSess, "spaces", map[string]any{"action": "branch", "memory": space, "branch": "budget-plan", "from": "main"})
	callMCPToolJSON(t, ctx, cliSess, "spaces", map[string]any{"action": "branch", "memory": space, "branch": "splurge-plan", "from": "main"})
	callMCPToolJSON(t, ctx, cliSess, "remember", map[string]any{"memory": space, "branch": "budget-plan", "path": "plan.md", "text": "Dining limit: 300 CHF\n"})
	callMCPToolJSON(t, ctx, cliSess, "remember", map[string]any{"memory": space, "branch": "splurge-plan", "path": "plan.md", "text": "Dining limit: 1800 CHF\n"})

	conflictRes := callMCPToolJSON(t, ctx, cliSess, "spaces", map[string]any{
		"action": "merge",
		"memory": space,
		"from":   "splurge-plan",
		"branch": "budget-plan",
	})
	if conflictRes["conflict"] != true || conflictRes["ok"] != false {
		t.Fatalf("expected structured conflict=true on overlapping merge, got: %+v", conflictRes)
	}
	resolvedRes := callMCPToolJSON(t, ctx, cliSess, "spaces", map[string]any{
		"action":   "merge",
		"memory":   space,
		"from":     "splurge-plan",
		"branch":   "budget-plan",
		"strategy": "theirs",
	})
	if resolvedRes["commit"] == nil {
		t.Fatalf("expected resolved merge commit with strategy=theirs, got: %+v", resolvedRes)
	}
	readResolved := callMCPToolJSON(t, ctx, cliSess, "spaces", map[string]any{
		"action": "read",
		"memory": space,
		"branch": "budget-plan",
		"path":   "plan.md",
	})
	if !strings.Contains(readResolved["text"].(string), "1800 CHF") {
		t.Fatalf("expected 1800 CHF after strategy=theirs merge, got: %+v", readResolved)
	}

	// 6. Branches + signed tag + tags.
	brList := callMCPToolJSON(t, ctx, cliSess, "spaces", map[string]any{"action": "branches", "memory": space})
	if int(brList["count"].(float64)) < 4 {
		t.Fatalf("expected >=4 branches, got: %+v", brList)
	}
	callMCPToolJSON(t, ctx, cliSess, "spaces", map[string]any{
		"action":  "tag",
		"memory":  space,
		"branch":  "main",
		"tag":     "v1-baseline",
		"message": "Baseline locked",
	})
	tagList := callMCPToolJSON(t, ctx, cliSess, "spaces", map[string]any{"action": "tags", "memory": space})
	if int(tagList["count"].(float64)) != 1 {
		t.Fatalf("expected 1 tag, got: %+v", tagList)
	}

	// 7. Loop breaker: POST /v1/verify with X-Nektar-No-Companion-Forward: 1 MUST NOT hit mockJudge!
	req1, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/v1/verify", bytes.NewBufferString(`{"token":"nektarr1.unknownToken000000"}`))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set(judgebridge.HeaderNoCompanionForward, "1")
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatalf("POST /v1/verify local-only failed: %v", err)
	}
	_ = resp1.Body.Close()
	if judgeVerifyHits.Load() != 0 {
		t.Fatalf("loop breaker violated: expected 0 Judge verify hops, got %d", judgeVerifyHits.Load())
	}

	// Without loop-breaker header, VerifyToken DOES forward once to Judge (with header set!).
	req2, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/v1/verify", bytes.NewBufferString(`{"token":"nektarr1.unknownToken000000"}`))
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("POST /v1/verify forwarded failed: %v", err)
	}
	_ = resp2.Body.Close()
	if judgeVerifyHits.Load() != 1 {
		t.Fatalf("expected 1 Judge verify hop without loop-breaker header, got %d", judgeVerifyHits.Load())
	}
}

func TestMCPDefaultSurfaceStrictMECEHygieneAndSecretFreeDoors(t *testing.T) {
	ctx := context.Background()
	app, err := service.Open(ctx, service.Config{
		Network: "memory",
		DataDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("open service: %v", err)
	}
	defer func() { _ = app.Close() }()

	// Seed a Secret Door with BOTH a secret value AND an operator-only VerifyCmd.
	dm := doors.NewManager(app.DB, app.Port, bstack.NewGroupRegistry())
	if _, err := dm.AddDoor(ctx, doors.AddDoorInput{
		Vault:     "brain",
		Name:      "stripe_webhook_key",
		Value:     []byte("SUPER-SECRET-DOOR-VALUE-NEVER-LEAK"),
		Kind:      "api_key",
		Scope:     []string{"curl https://api.stripe.com/*"},
		GrantMode: "standing",
		VerifyCmd: "curl -H 'Authorization: Bearer INTERNAL_OP_ONLY'",
		Why:       "Webhook signature check",
	}); err != nil {
		t.Fatalf("AddDoor: %v", err)
	}

	mcpSrv := NewMCPServer(app, "1.3.0-test")
	tClient, tServer := mcp.NewInMemoryTransports()
	srvSess, err := mcpSrv.Connect(ctx, tServer, nil)
	if err != nil {
		t.Fatalf("mcp server connect: %v", err)
	}
	defer srvSess.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "mece-audit", Version: "1.0"}, nil)
	cliSess, err := client.Connect(ctx, tClient, nil)
	if err != nil {
		t.Fatalf("mcp client connect: %v", err)
	}
	defer cliSess.Close()

	// 1. Default standalone nektar-memory surface has 7 tools (remember, recall, groundedAnswer, verify, spaces, hygiene, handoff)
	//    with legacy "memory" hidden from tools/list (yet still working on tools/call!) and zero "ilang" clutter!
	listRes, err := cliSess.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	names := make(map[string]*mcp.Tool, len(listRes.Tools))
	for _, tool := range listRes.Tools {
		names[tool.Name] = tool
	}
	for _, want := range []string{"remember", "recall", "groundedAnswer", "verify", "spaces", "hygiene", "handoff"} {
		if names[want] == nil {
			t.Fatalf("expected canonical tool %q in tools/list, got %+v", want, names)
		}
		if names[want].Title == "" || names[want].Annotations == nil {
			t.Fatalf("expected MCP 2025-06-18 Title and Annotations on tool %q, got title=%q ann=%+v", want, names[want].Title, names[want].Annotations)
		}
	}
	for _, ro := range []string{"recall", "groundedAnswer", "verify"} {
		if !names[ro].Annotations.ReadOnlyHint {
			t.Fatalf("expected ReadOnlyHint=true on %q", ro)
		}
	}
	if names["hygiene"].Annotations.DestructiveHint == nil || !*names["hygiene"].Annotations.DestructiveHint {
		t.Fatalf("expected honest DestructiveHint=true on hygiene (includes forget/undo)")
	}
	if len(listRes.Tools) != 7 || names["ilang"] != nil || names["memory"] != nil {
		t.Fatalf("expected 7 canonical tools without ilang or legacy memory in tools/list, got %d: %+v", len(listRes.Tools), names)
	}

	// Verify plain-English zone schema and zero BSV autoAnchor noise in remember schema.
	remSchemaJSON, _ := json.Marshal(names["remember"].InputSchema)
	if !strings.Contains(string(remSchemaJSON), `"zone"`) || strings.Contains(string(remSchemaJSON), `"autoAnchor"`) {
		t.Fatalf("expected plain-English zone without autoAnchor in remember schema: %s", string(remSchemaJSON))
	}

	// 2. remember with plain-English zone="working_memory", groundedAnswer via flat space/seq/quote, then hygiene(action="summary") + audit + clients + sync.
	remOut := callMCPToolJSON(t, ctx, cliSess, "remember", map[string]any{
		"space": "mece-space",
		"zone":  "working_memory",
		"path":  "notes.md",
		"text":  "Clean active note for hygiene and PR proof check.",
	})
	remSeq := int64(remOut["seq"].(float64))

	gaOut := callMCPToolJSON(t, ctx, cliSess, "groundedAnswer", map[string]any{
		"claims": []map[string]any{
			{
				"text": "Clean active note for hygiene and PR proof check.",
				"citations": []map[string]any{
					{"space": "mece-space", "seq": remSeq, "quote": "Clean active note for hygiene and PR proof check."},
				},
			},
		},
	})
	if gaTok, _ := gaOut["receiptToken"].(string); !strings.HasPrefix(gaTok, "nektarr1.") {
		t.Fatalf("expected groundedAnswer receiptToken using space/seq/quote schema, got: %+v", gaOut)
	}

	hygSumOut := callMCPToolJSON(t, ctx, cliSess, "hygiene", map[string]any{
		"action": "summary",
	})
	hygOut, _ := hygSumOut["hygiene"].(map[string]any)
	if hygOut == nil || int(hygOut["workingMemoryNotes"].(float64)) < 1 {
		t.Fatalf("expected workingMemoryNotes >= 1 in hygiene(action=summary), got: %+v", hygSumOut)
	}

	auditOut := callMCPToolJSON(t, ctx, cliSess, "hygiene", map[string]any{"action": "audit", "space": "mece-space"})
	if auditOut["ok"] != true {
		t.Fatalf("expected ok=true from hygiene(action=audit), got: %+v", auditOut)
	}
	clientsOut := callMCPToolJSON(t, ctx, cliSess, "hygiene", map[string]any{"action": "clients"})
	if clientsOut["ok"] != true {
		t.Fatalf("expected ok=true from hygiene(action=clients), got: %+v", clientsOut)
	}
	syncOut := callMCPToolJSON(t, ctx, cliSess, "hygiene", map[string]any{"action": "sync"})
	if syncOut["paired"] != false {
		t.Fatalf("expected paired=false when Judge sync is unpaired, got: %+v", syncOut)
	}

	// 3. hygiene(action="doors") lists bsecret:// handles while stripping BOTH secret values AND operator-only verifyCmd!
	doorsOut := callMCPToolJSON(t, ctx, cliSess, "hygiene", map[string]any{
		"action": "doors",
		"space":  "brain",
	})
	rawDoors, _ := json.Marshal(doorsOut)
	if !strings.Contains(strings.ToLower(string(rawDoors)), "stripe_webhook_key") {
		t.Fatalf("expected stripe_webhook_key handle in hygiene(action=doors), got: %s", string(rawDoors))
	}
	if strings.Contains(string(rawDoors), "SUPER-SECRET-DOOR-VALUE-NEVER-LEAK") || strings.Contains(string(rawDoors), "INTERNAL_OP_ONLY") || strings.Contains(string(rawDoors), "verifyCmd") {
		t.Fatalf("SECURITY FAILURE: secret value or operator verifyCmd leaked in hygiene(action=doors): %s", string(rawDoors))
	}

	// 4. handoff(action="pr_proof") + handoff(action="boot_packet") + Locked Vault export rejection!
	prOut := callMCPToolJSON(t, ctx, cliSess, "handoff", map[string]any{
		"action": "pr_proof",
		"space":  "mece-space",
		"seq":    remSeq,
		"dryRun": true,
	})
	if prOut["markdown"] == nil && prOut["proofBlock"] == nil {
		rawPR, _ := json.Marshal(prOut)
		if !strings.Contains(string(rawPR), "nektar") {
			t.Fatalf("unexpected handoff(pr_proof) output: %s", string(rawPR))
		}
	}
	bootOut := callMCPToolJSON(t, ctx, cliSess, "handoff", map[string]any{
		"action": "boot_packet",
		"space":  "mece-space",
	})
	if len(bootOut) == 0 {
		t.Fatalf("expected non-empty boot_packet")
	}
	lockedExportRes, err := cliSess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "handoff",
		Arguments: map[string]any{"action": "export_zip", "space": "mece-space", "zone": "locked_vault"},
	})
	if err != nil || !lockedExportRes.IsError {
		t.Fatalf("expected handoff(export_zip, zone=locked_vault) to fail closed, got err=%v res=%+v", err, lockedExportRes)
	}

	// 5. Clean cutover: legacy "memory" monolith is completely removed from tools/call as well as tools/list!
	if _, legacyErr := cliSess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "memory",
		Arguments: map[string]any{"action": "list"},
	}); legacyErr == nil {
		t.Fatal("expected removed legacy 'memory' monolith tool call to return unknown-tool error")
	}
}


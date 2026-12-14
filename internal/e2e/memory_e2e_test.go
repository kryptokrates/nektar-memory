package e2e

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

	"github.com/kryptokrates/nektar-core/archive"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"

	"github.com/kryptokrates/nektar-memory/internal/dock"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/kryptokrates/nektar-memory/internal/server"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func TestUniversalDockNonClobberingWithNektarJudge(t *testing.T) {
	dir := t.TempDir()
	mcpPath := filepath.Join(dir, ".mcp.json")

	// Pre-existing `nektar` (Robot Judge) MCP entry MUST be preserved intact.
	initial := `{"mcpServers":{"nektar":{"command":"nektar","args":["mcp"]}}}`
	if err := os.WriteFile(mcpPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	res := dock.ApplyProjectMemory(dir, dock.Options{})
	if res.Error != "" {
		t.Fatalf("ApplyProjectMemory failed: %s", res.Error)
	}
	raw, err := os.ReadFile(mcpPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		MCPServers map[string]map[string]any `json:"mcpServers"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	if _, hasJudge := parsed.MCPServers["nektar"]; !hasJudge {
		t.Fatalf("existing nektar Robot Judge MCP entry was clobbered:\n%s", string(raw))
	}
	memEntry, hasMem := parsed.MCPServers["nektar-memory"]
	if !hasMem || memEntry["command"] != "nektar-memory" {
		t.Fatalf("expected coexisting nektar-memory MCP entry, got:\n%s", string(raw))
	}
}

func TestEndToEndMarkdownSyncFTS5ArchiveAndJudgeBridge(t *testing.T) {
	ctx := context.Background()

	// Spin up a loopback Judge mock speaking nektar's exact /v1/lawbook/{shard}/facts & /v1/adjudicate routes.
	var syncedFacts judgebridge.SyncFactsRequest
	gateVerdict := "DENIED"
	judgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/health":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "version": "0.5.5", "network": "memory"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/lawbook/finance/facts":
			_ = json.NewDecoder(r.Body).Decode(&syncedFacts)
			_ = json.NewEncoder(w).Encode(judgebridge.SyncFactsResult{Shard: "finance", Seq: 1, ABoxRoot: "deadbeef"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/adjudicate":
			_ = json.NewEncoder(w).Encode(judgebridge.AdjudicateResponse{
				Verdict:      gateVerdict,
				ReceiptToken: "nektarr1.judgegate0123456789abcdef",
				Reason:       "policy check",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer judgeSrv.Close()

	app, err := service.Open(ctx, service.Config{
		DataDir:          t.TempDir(),
		Network:          "memory",
		JudgeURL:         judgeSrv.URL,
		RequireJudgeGate: false,
		JudgePolicyShard: "governance",
	})
	if err != nil {
		t.Fatalf("service.Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	// 1. Sync a workspace Markdown file containing headings, a [!LOCK] secret, and YAML nektar_facts.
	ws := t.TempDir()
	mdPath := filepath.Join(ws, "TREASURY.md")
	mdContent := `---
title: Treasury Rules
nektar_shard: finance
nektar_facts:
  - 'tx_limit("eur", 5000)'
  - 'agent_role("agent-1", "trader")'
---

# Settlement Policy

All EUR treasury transfers cap at 5000 EUR per settlement window.

> [!LOCK]
> Internal bank routing code is DE89-SECRET-VAULT-42.
`
	if err := os.WriteFile(mdPath, []byte(mdContent), 0o600); err != nil {
		t.Fatal(err)
	}

	syncRep, err := app.SyncWorkspace(ctx, ws, "project/treasury", "main")
	if err != nil {
		t.Fatalf("SyncWorkspace: %v", err)
	}
	if syncRep.UpdatedSections == 0 || syncRep.SiphonedOnlyMe != 1 {
		t.Fatalf("expected sections synced and 1 [!LOCK] siphoned, got %+v", syncRep)
	}
	// Verify secret was scrubbed from disk and replaced with [!LOCKED] stub.
	onDisk, _ := os.ReadFile(mdPath)
	if bytes.Contains(onDisk, []byte("DE89-SECRET-VAULT-42")) || !bytes.Contains(onDisk, []byte("[!LOCKED]")) {
		t.Fatalf("expected [!LOCK] block to be siphoned to [!LOCKED] stub on disk:\n%s", string(onDisk))
	}

	// 2. FTS5 recall returns public section and NEVER leaks Locked L80 secret.
	hits, err := app.Recall(ctx, service.RecallOptions{
		ClientID: "mcp:test",
		Space:    "project/treasury",
		Query:    "5000 EUR settlement",
	})
	if err != nil || len(hits) == 0 {
		t.Fatalf("expected FTS5 recall hit, got len=%d err=%v", len(hits), err)
	}
	secretHits, _ := app.Index.SearchFTS(ctx, "DE89 SECRET VAULT", "", 10)
	if len(secretHits) != 0 {
		t.Fatalf("PRIVACY LEAK: locked block indexed in FTS5: %+v", secretHits)
	}

	// 3. Space pause hides notes from AI clients while keeping owner view intact.
	if err := app.Index.SetSpaceState(ctx, "project/treasury", memindex.SpacePaused); err != nil {
		t.Fatal(err)
	}
	pausedRecall, _ := app.Recall(ctx, service.RecallOptions{ClientID: "mcp:test", Space: "project/treasury", Query: "settlement"})
	if len(pausedRecall) != 0 {
		t.Fatalf("expected paused space to return 0 items to AI client, got %d", len(pausedRecall))
	}
	_ = app.Index.SetSpaceState(ctx, "project/treasury", memindex.SpaceActive)

	// 4. Ground a claim and embed receipt callout into Markdown, then verify offline!
	ga, err := app.Engine.GroundedAnswer(ctx, memengine.GroundedAnswerInput{
		Claims: []receipt.Claim{{
			Text:  "All EUR treasury transfers cap at 5000 EUR per settlement window.",
			Cites: []receipt.FragmentRef{{Shard: "project/treasury", Seq: hits[0].Seq}},
		}},
		AllowUnanchoredDraft: true,
	})
	if err != nil || ga.ReceiptToken == "" {
		t.Fatalf("GroundedAnswer failed: ga=%+v err=%v", ga, err)
	}
	callout := judgebridge.FormatReceiptCallout("VERIFIED", ga.ReceiptToken, ga.VerifyURL)
	mdWithReceipt := string(onDisk) + "\n" + callout
	mdVer, err := app.VerifyMarkdownFile(ctx, []byte(mdWithReceipt))
	if err != nil || !mdVer.OK || len(mdVer.EmbeddedReceipts) != 1 {
		t.Fatalf("VerifyMarkdownFile failed: ver=%+v err=%v", mdVer, err)
	}

	// 5. Anchor & export standard .zip Open Memory Archive, then verify offline via nektar-core/archive!
	if _, err := app.Engine.AnchorShard(ctx, "project/treasury"); err != nil {
		t.Fatalf("AnchorShard: %v", err)
	}
	zipBytes, _, err := app.ExportSpaceArchive(ctx, "project/treasury", "main", "owner", false)
	if err != nil || len(zipBytes) == 0 {
		t.Fatalf("ExportSpaceArchive: %v", err)
	}
	if bytes.Contains(zipBytes, []byte("DE89-SECRET-VAULT-42")) {
		t.Fatal("PRIVACY LEAK: Locked secret leaked into shareable .zip Open Memory Archive")
	}
	arcVer, err := archive.VerifySpaceArchive(ctx, zipBytes, archive.ArchiveVerifyOptions{OfflineStructural: true})
	if err != nil || !arcVer.OK {
		t.Fatalf("offline archive.VerifySpaceArchive failed: rep=%+v err=%v", arcVer, err)
	}

	// 6. Sync structured YAML frontmatter facts to nektar Robot Judge Law Book!
	syncRes, ex, err := app.SyncMarkdownFactsToJudge(ctx, mdPath, "", false)
	if err != nil || syncRes.Seq != 1 || len(ex.Atoms) != 2 || len(syncedFacts.Atoms) != 2 {
		t.Fatalf("SyncMarkdownFactsToJudge failed: res=%+v ex=%+v body=%+v err=%v", syncRes, ex, syncedFacts, err)
	}

	// 7. Policy-gated Unseal fails closed on DENIED and succeeds on PROVEN!
	app.Judge = judgebridge.New(judgebridge.Config{
		BaseURL:           judgeSrv.URL,
		RequirePolicyGate: true,
		PolicyShard:       "governance",
	})
	if _, _, err := app.UnsealFile(ctx, mdPath, "owner", "project/treasury"); err == nil {
		t.Fatal("expected policy-gated UnsealFile to fail closed on DENIED verdict")
	}
	gateVerdict = "PROVEN"
	nUnsealed, gateResp, err := app.UnsealFile(ctx, mdPath, "owner", "project/treasury")
	if err != nil || nUnsealed != 1 || gateResp == nil || gateResp.Verdict != "PROVEN" {
		t.Fatalf("expected PROVEN policy-gated UnsealFile to unseal 1 block, got n=%d gate=%+v err=%v", nUnsealed, gateResp, err)
	}
	restored, _ := os.ReadFile(mdPath)
	if !bytes.Contains(restored, []byte("DE89-SECRET-VAULT-42")) {
		t.Fatalf("expected unsealed secret back in %s", mdPath)
	}

	// 8. Smoke-test headless HTTP server endpoints (/v1/health, /readyz, /v1/spaces, /v1/judge/status, /v1/doors, / redirect).
	srv := server.New(app, "0.2.0-test")
	for _, path := range []string{"/v1/health", "/readyz", "/v1/spaces", "/v1/judge/status", "/v1/access-log", "/v1/doors/personal"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s returned HTTP %d: %s", path, rec.Code, strings.TrimSpace(rec.Body.String()))
		}
	}
	redir := httptest.NewRecorder()
	srv.ServeHTTP(redir, httptest.NewRequest(http.MethodGet, "/", nil))
	if redir.Code != http.StatusFound || !strings.HasSuffix(redir.Header().Get("Location"), "/brain") {
		t.Fatalf("GET / expected 302 redirect to unified Console /brain, got HTTP %d loc=%q", redir.Code, redir.Header().Get("Location"))
	}
}

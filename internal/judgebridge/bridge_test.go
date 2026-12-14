package judgebridge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExtractFrontmatterAndFencedFacts(t *testing.T) {
	md := `---
title: Treasury Policy
nektar_shard: finance
nektar_domain: treasury
nektar_tier: 10
nektar_facts:
  - 'tx_limit("eur", 5000)'
  - 'agent_role("agent-1", "trader")'
---

# Overview
This prose stays strictly inside nektar-memory and is never sent to nektar Law Book.

` + "```nektar-facts\n# comment ignored\napproved_vendor(\"acme\")\ntx_limit(\"eur\", 5000)\n```" + `

> [!NOTE] Nektar Verdict: PROVEN
> receipt: nektarr1.ABCDEFGHIJKLMNOPQRSTUVWX1234567890
`
	ex := ExtractFrontmatterFacts([]byte(md))
	if ex.Shard != "finance" || ex.Domain != "treasury" || ex.Tier != 10 {
		t.Fatalf("unexpected extracted header: %+v", ex)
	}
	if len(ex.Atoms) != 3 {
		t.Fatalf("expected 3 deduplicated ground atoms, got %d: %v", len(ex.Atoms), ex.Atoms)
	}
	rcps := ExtractEmbeddedReceipts([]byte(md))
	if len(rcps) != 1 || rcps[0].Kind != "receipt" || !strings.HasPrefix(rcps[0].Token, "nektarr1.") {
		t.Fatalf("unexpected embedded receipts: %+v", rcps)
	}
}

func TestJudgeBridgeClientSyncFactsAndPolicyGate(t *testing.T) {
	var gotFactsBody SyncFactsRequest
	var verdictToReturn = "PROVEN"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/health":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "version": "0.5.5", "network": "memory"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/lawbook/finance/facts":
			_ = json.NewDecoder(r.Body).Decode(&gotFactsBody)
			_ = json.NewEncoder(w).Encode(SyncFactsResult{Shard: "finance", Seq: 7, ABoxRoot: "abcd"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/adjudicate":
			_ = json.NewEncoder(w).Encode(AdjudicateResponse{Verdict: verdictToReturn, ReceiptToken: "nektarr1.testtoken0123456789"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := New(Config{
		BaseURL:           srv.URL,
		RequirePolicyGate: true,
		PolicyShard:       "governance",
	})
	ctx := context.Background()

	h := client.Health(ctx)
	if !h.Connected || h.Version != "0.5.5" {
		t.Fatalf("unexpected health: %+v", h)
	}

	syncRes, err := client.SyncFacts(ctx, SyncFactsRequest{
		Shard:      "finance",
		Path:       "POLICY.md",
		Atoms:      []string{`tx_limit("eur", 5000)`},
		Annotation: "source=POLICY.md@commit123",
	})
	if err != nil || syncRes.Seq != 7 || len(gotFactsBody.Atoms) != 1 {
		t.Fatalf("SyncFacts failed: res=%+v err=%v body=%+v", syncRes, err, gotFactsBody)
	}

	// Gate allows on PROVEN
	adj, err := client.CheckPolicyGate(ctx, "unseal", "owner", "finance", "POLICY.md")
	if err != nil || adj == nil || adj.Verdict != "PROVEN" {
		t.Fatalf("expected PROVEN gate pass, got adj=%+v err=%v", adj, err)
	}

	// Gate fails closed on DENIED
	verdictToReturn = "DENIED"
	if _, err := client.CheckPolicyGate(ctx, "unseal", "agent-1", "finance", "POLICY.md"); err == nil {
		t.Fatal("expected DENIED policy gate to fail closed")
	}
}

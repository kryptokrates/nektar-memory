package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kryptokrates/nektar-memory/internal/service"
)

func TestMCPSection5StrictAnchoredOnlyRecallAndGroundedAnswer(t *testing.T) {
	ctx := context.Background()
	app, err := service.Open(ctx, service.Config{
		Network: "memory",
		DataDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("open service: %v", err)
	}
	defer func() { _ = app.Close() }()

	mcpSrv := NewMCPServer(app, "0.1.0-test")
	tClient, tServer := mcp.NewInMemoryTransports()
	srvSess, err := mcpSrv.Connect(ctx, tServer, nil)
	if err != nil {
		t.Fatalf("mcp server connect: %v", err)
	}
	defer srvSess.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "s5-test", Version: "0.1"}, nil)
	cliSess, err := client.Connect(ctx, tClient, nil)
	if err != nil {
		t.Fatalf("mcp client connect: %v", err)
	}
	defer cliSess.Close()

	const space = "s5-oracle-of-record"
	const claimText = "Basel III capital floor is 8 percent."

	rem := callMCPToolJSON(t, ctx, cliSess, "remember", map[string]any{
		"space": space,
		"path":  "policy.md",
		"text":  claimText,
	})
	seq := int64(rem["seq"].(float64))

	// 1. Default local-first recall sees unanchored draft.
	recDefault := callMCPToolJSON(t, ctx, cliSess, "recall", map[string]any{
		"space": space,
		"query": "Basel III",
	})
	if int(recDefault["count"].(float64)) != 1 {
		t.Fatalf("expected 1 note in default local-first recall, got %+v", recDefault)
	}

	// 2. Paper §5 strict anchoredOnly recall MUST exclude unanchored draft (BatchN < 0).
	recStrict := callMCPToolJSON(t, ctx, cliSess, "recall", map[string]any{
		"space":        space,
		"query":        "Basel III",
		"anchoredOnly": true,
	})
	if int(recStrict["count"].(float64)) != 0 {
		t.Fatalf("expected 0 notes under anchoredOnly=true before anchoring, got %+v", recStrict)
	}

	// 3. Paper §5 strict groundedAnswer(allowUnanchoredDraft: false) MUST reject unanchored citation
	// (regression test: previously a bool zero-value silently overrode false back to true).
	claims := []map[string]any{{
		"text": claimText,
		"citations": []map[string]any{{
			"space": space,
			"seq":   seq,
			"quote": claimText,
		}},
	}}
	strictRes, err := cliSess.CallTool(ctx, &mcp.CallToolParams{
		Name: "groundedAnswer",
		Arguments: map[string]any{
			"claims":               claims,
			"allowUnanchoredDraft": false,
		},
	})
	if err != nil {
		t.Fatalf("CallTool(groundedAnswer strict) transport error: %v", err)
	}
	if !strictRes.IsError {
		// If groundedAnswer returns a structured ungrounded report instead of error, verify zero kept claims & no grounded checkResult.
		if len(strictRes.Content) == 0 {
			t.Fatal("expected rejection for unanchored draft when allowUnanchoredDraft=false")
		}
		tc, ok := strictRes.Content[0].(*mcp.TextContent)
		if !ok {
			t.Fatalf("unexpected content type %T", strictRes.Content[0])
		}
		var out map[string]any
		if uErr := json.Unmarshal([]byte(tc.Text), &out); uErr != nil {
			t.Fatalf("decode groundedAnswer output: %v", uErr)
		}
		rawOut, _ := json.Marshal(out)
		if strings.Contains(string(rawOut), `"grounded":true`) || strings.Contains(string(rawOut), `"checkResult":"grounded"`) {
			t.Fatalf("REGRESSION: allowUnanchoredDraft=false accepted unanchored local draft: %s", string(rawOut))
		}
	}

	// 4. Default groundedAnswer (allowUnanchoredDraft omitted) keeps local-first ergonomics.
	defaultGA := callMCPToolJSON(t, ctx, cliSess, "groundedAnswer", map[string]any{
		"claims": claims,
	})
	if tok, _ := defaultGA["receiptToken"].(string); !strings.HasPrefix(tok, "nektarr1.") {
		t.Fatalf("expected default local-first groundedAnswer receiptToken, got %+v", defaultGA)
	}

	// 5. Anchor the Space on-chain (memory BSV chain) -> both strict anchoredOnly recall and strict groundedAnswer MUST pass.
	if _, err := app.Engine.AnchorShard(ctx, space); err != nil {
		t.Fatalf("Engine.AnchorShard(%s): %v", space, err)
	}

	recAnchored := callMCPToolJSON(t, ctx, cliSess, "recall", map[string]any{
		"space":        space,
		"query":        "Basel III",
		"anchoredOnly": true,
	})
	if int(recAnchored["count"].(float64)) != 1 {
		t.Fatalf("expected 1 anchored note under anchoredOnly=true after Anchor, got %+v", recAnchored)
	}

	strictAnchoredGA := callMCPToolJSON(t, ctx, cliSess, "groundedAnswer", map[string]any{
		"claims":               claims,
		"allowUnanchoredDraft": false,
	})
	if tok, _ := strictAnchoredGA["receiptToken"].(string); !strings.HasPrefix(tok, "nektarr1.") {
		t.Fatalf("expected strict anchored groundedAnswer receiptToken after Anchor, got %+v", strictAnchoredGA)
	}
	rawAnchored, _ := json.Marshal(strictAnchoredGA)
	if !strings.Contains(string(rawAnchored), `"grounded":true`) {
		t.Fatalf("expected grounded=true after anchoring under allowUnanchoredDraft=false, got: %s", string(rawAnchored))
	}
}

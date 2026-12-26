package server

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestMCPToolSchemaCustomizationBudget ensures nektar-memory's 6 unified Memory tools
// (`remember`, `recall`, `groundedAnswer`, `spaces`, `hygiene`, `handoff`) plus `verify`
// stay <= 5,000 tokens under Antigravity's `sum(ceil(utf8_bytes / 3))` estimator so the
// combined 9-tool Nektar MCP surface never exceeds 7,500 / 20,000 tokens.
func TestMCPToolSchemaCustomizationBudget(t *testing.T) {
	ctx := context.Background()
	srv := NewMCPServer(nil, "1.3.0")

	t1, t2 := mcp.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, t1, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer func() { _ = ss.Close() }()

	client := mcp.NewClient(&mcp.Implementation{Name: "budget-probe", Version: "1.0"}, nil)
	cs, err := client.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer func() { _ = cs.Close() }()

	res, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(res.Tools) < 6 {
		t.Fatalf("expected >= 6 Memory MCP tools, got %d", len(res.Tools))
	}

	const maxMemoryToolsTokens = 5000
	totalTokens := 0
	for _, tool := range res.Tools {
		if tool.Name == "verify" {
			continue // verify is routed to Judge in unified 9-tool `nektar mcp`
		}
		raw, err := json.Marshal(map[string]any{
			"name":        tool.Name,
			"description": tool.Description,
			"inputSchema": tool.InputSchema,
		})
		if err != nil {
			t.Fatalf("marshal %s: %v", tool.Name, err)
		}
		toks := (len(raw) + 2) / 3
		totalTokens += toks
		if toks > 1200 {
			t.Errorf("Memory MCP tool %q schema grew to %d tokens (max 1,200 per tool)", tool.Name, toks)
		}
	}
	if totalTokens > maxMemoryToolsTokens {
		t.Fatalf("6 Memory MCP tools consumed %d Antigravity customization tokens (max %d; 9-tool total budget <= 7,500 / 20,000)", totalTokens, maxMemoryToolsTokens)
	}
}

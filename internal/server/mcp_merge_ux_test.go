package server

import (
	"context"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kryptokrates/nektar-memory/internal/service"
)

func TestMCPMergeConflictResolveWithHintsAndAliases(t *testing.T) {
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
	client := mcp.NewClient(&mcp.Implementation{Name: "merge-ux-test", Version: "0.1"}, nil)
	cliSess, err := client.Connect(ctx, tClient, nil)
	if err != nil {
		t.Fatalf("mcp client connect: %v", err)
	}
	defer cliSess.Close()

	// Seed shared base commit on main.
	_ = callMCPToolJSON(t, ctx, cliSess, "remember", map[string]any{
		"memory": "merge-ux",
		"path":   "plan.md",
		"text":   "budget: 1000\n",
	})
	// Fork branch "draft" from main.
	_ = callMCPToolJSON(t, ctx, cliSess, "memory", map[string]any{
		"action": "branch",
		"memory": "merge-ux",
		"branch": "draft",
		"from":   "main",
	})
	// Diverge both branches on plan.md.
	_ = callMCPToolJSON(t, ctx, cliSess, "remember", map[string]any{
		"memory": "merge-ux",
		"branch": "main",
		"path":   "plan.md",
		"text":   "budget: 1500 (main)\n",
	})
	_ = callMCPToolJSON(t, ctx, cliSess, "remember", map[string]any{
		"memory": "merge-ux",
		"branch": "draft",
		"path":   "plan.md",
		"text":   "budget: 2500 (draft)\n",
	})

	// 1. Merge without strategy returns structured conflict + ready-to-call resolveWith templates.
	clash := callMCPToolJSON(t, ctx, cliSess, "memory", map[string]any{
		"action": "merge",
		"memory": "merge-ux",
		"source": "draft",
		"branch": "main",
	})
	if clash["conflict"] != true {
		t.Fatalf("expected conflict=true, got %+v", clash)
	}
	rw, ok := clash["resolveWith"].(map[string]any)
	if !ok {
		t.Fatalf("expected resolveWith map in conflict payload, got %+v", clash)
	}
	oursCall, ok := rw["ours"].(map[string]any)
	if !ok || oursCall["strategy"] != "ours" || oursCall["source"] != "draft" || oursCall["branch"] != "main" {
		t.Fatalf("unexpected resolveWith.ours: %+v", rw["ours"])
	}
	theirsCall, ok := rw["theirs"].(map[string]any)
	if !ok || theirsCall["strategy"] != "theirs" {
		t.Fatalf("unexpected resolveWith.theirs: %+v", rw["theirs"])
	}

	// 2. Resolve in ONE call using natural alias "keep_ours".
	resolved := callMCPToolJSON(t, ctx, cliSess, "memory", map[string]any{
		"action":   "merge",
		"memory":   "merge-ux",
		"source":   "draft",
		"branch":   "main",
		"strategy": "keep_ours",
	})
	if resolved["conflict"] == true {
		t.Fatalf("expected clean merge with strategy='keep_ours', got %+v", resolved)
	}

	// Verify main kept "budget: 1500 (main)".
	readOut := callMCPToolJSON(t, ctx, cliSess, "memory", map[string]any{
		"action": "read",
		"memory": "merge-ux",
		"branch": "main",
		"path":   "plan.md",
	})
	content, _ := readOut["text"].(string)
	if !strings.Contains(content, "1500 (main)") {
		t.Fatalf("expected main content preserved after keep_ours, got %+v", readOut)
	}
}

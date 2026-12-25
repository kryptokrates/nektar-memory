package server

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func effectiveMCPClientID(req *mcp.CallToolRequest, clientID string) string {
	cid := strings.TrimSpace(clientID)
	if cid != "" && !strings.EqualFold(cid, "mcp") && !strings.EqualFold(cid, "http") {
		return cid
	}
	if name := mcpSessionClientName(req); name != "" {
		return name
	}
	if cid != "" {
		return cid
	}
	return "mcp"
}

func mcpSessionClientName(req *mcp.CallToolRequest) string {
	if req == nil || req.Session == nil {
		return ""
	}
	ip := req.Session.InitializeParams()
	if ip == nil || ip.ClientInfo == nil {
		return ""
	}
	return strings.TrimSpace(ip.ClientInfo.Name)
}

func registerActiveLawMCPResource(srv *mcp.Server, app *service.App) {
	srv.AddResourceTemplate(&mcp.ResourceTemplate{
		URITemplate: "nektar://spaces/{space}/active-law",
		Name:        "Space Rules",
		Description: "Fragment-backed PreToolUse & LawBook rules mechanically enforced by nektar gate for a Space.",
		MIMEType:    "application/json",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		sp := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(req.Params.URI, "nektar://spaces/"), "/active-law"))
		if sp == "" {
			sp = memengine.PersonalSpace
		}
		var laws []fragstore.ActiveLawRow
		var auth []fragstore.AuthorityFragmentRow
		if app != nil && app.DB != nil {
			laws = fragstore.ListActiveLawFragments(ctx, app.DB, sp)
			auth = fragstore.ListAuthorityFragments(ctx, app.DB, sp)
		}
		if laws == nil {
			laws = []fragstore.ActiveLawRow{}
		}
		if auth == nil {
			auth = []fragstore.AuthorityFragmentRow{}
		}
		b, _ := json.Marshal(map[string]any{"ok": true, "space": sp, "count": len(laws), "activeLaw": laws, "authority": auth})
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{URI: req.Params.URI, MIMEType: "application/json", Text: string(b)}},
		}, nil
	})
}

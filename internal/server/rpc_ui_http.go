package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kryptokrates/nektar-memory/internal/service"
	"github.com/kryptokrates/nektar-memory/internal/uisurface"
)

const uiAuthCookieName = "nektar_ui_auth"

func (s *Server) registerRPCRoutes() {
	s.mux.HandleFunc("POST /v1/rpc", s.handleParameterlessRPC)
	s.mux.HandleFunc("GET /v1/ui/memory", s.handleServeMemoryUI)
	s.mux.HandleFunc("POST /v1/session/allow-origin", s.handleAllowUIOrigin)
	s.mux.HandleFunc("POST /v1/session/pair", s.handlePairUISession)
}

func (s *Server) handleServeMemoryUI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, uisurface.MemoryAppHTML())
}

func (s *Server) handleParameterlessRPC(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req uisurface.RPCRequest
	if r.ContentLength != 0 {
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}
	caller := uisurface.InferOwnerRPCClient(r)
	req.Caller = caller
	req.IsOwner = uisurface.IsTrustedOwnerUIClient(caller)
	res, err := uisurface.Dispatch(r.Context(), s.App, req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	switch strings.ToLower(strings.TrimSpace(req.Op)) {
	case "vault.add", "vault.rotate", "vault.delete", "vault.shred", "vault.unlock", "vault.reveal":
		s.publishEvent("vault", strings.ToLower(strings.TrimSpace(req.Op)), map[string]any{"space": req.Space})
	case "memory.delete", "memory.edit", "memory.save":
		s.publishEvent("shard:"+strings.TrimSpace(req.Space), strings.ToLower(strings.TrimSpace(req.Op)), map[string]any{"space": req.Space})
	}
	out := map[string]any{"ok": true, "result": res}
	if feed, ok := res.(*uisurface.MemoryFeedResult); ok {
		uisurface.EnrichMemoryCards(r.Context(), s.App, feed.Items)
		out["a2ui"] = json.RawMessage(uisurface.BuildMemoryDataModelJSON(feed))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) isPairedUIOrigin(origin string) bool {
	norm, err := uisurface.NormalizeLoopbackOrigin(origin)
	if err != nil || s == nil || s.App == nil {
		return false
	}
	f := uisurface.LoadPairedOrigins(s.App.DataDir)
	_, ok := f.Origins[norm]
	return ok
}

func (s *Server) handleAllowUIOrigin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var body struct {
		Origin string `json:"origin"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if s == nil || s.App == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "service unavailable"})
		return
	}
	norm, code, err := uisurface.ApproveUIOrigin(s.App.DataDir, body.Origin)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "origin": norm, "pairCode": code})
}

func (s *Server) handlePairUISession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var body struct {
		Origin   string `json:"origin"`
		PairCode string `json:"pairCode"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	effOrigin := strings.TrimSpace(r.Header.Get("Origin"))
	if effOrigin == "" {
		effOrigin = body.Origin
	}
	norm, err := uisurface.NormalizeLoopbackOrigin(effOrigin)
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "untrusted origin"})
		return
	}
	dataDir := ""
	if s != nil && s.App != nil {
		dataDir = s.App.DataDir
	}
	f := uisurface.LoadPairedOrigins(dataDir)
	entry, ok := f.Origins[norm]
	code := strings.TrimSpace(body.PairCode)
	if !ok || code == "" || len(code) != len(entry.PairCode) || subtle.ConstantTimeCompare([]byte(strings.ToUpper(code)), []byte(strings.ToUpper(entry.PairCode))) != 1 {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "invalid pairing code or unapproved origin"})
		return
	}
	tokBuf := make([]byte, 32)
	if _, err := rand.Read(tokBuf); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "entropy error"})
		return
	}
	sessTok := hex.EncodeToString(tokBuf)
	s.uiSessions.Store(sessTok, time.Now().Add(24*time.Hour).Unix())
	//nolint:gosec // G124: loopback HTTP-only server; cookie is HttpOnly + SameSite=Strict + Secure when TLS is present.
	http.SetCookie(w, &http.Cookie{
		Name:     uiAuthCookieName,
		Value:    sessTok,
		Path:     "/",
		MaxAge:   86400,
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "origin": norm, "authenticated": true})
}

func (s *Server) hasValidUISessionCookie(r *http.Request) bool {
	c, err := r.Cookie(uiAuthCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return false
	}
	expAny, ok := s.uiSessions.Load(strings.TrimSpace(c.Value))
	if !ok {
		return false
	}
	exp, _ := expAny.(int64)
	if time.Now().Unix() > exp {
		s.uiSessions.Delete(strings.TrimSpace(c.Value))
		return false
	}
	return true
}

func registerUniversalUIMCPResources(srv *mcp.Server) {
	srv.AddResource(&mcp.Resource{
		URI:         uisurface.A2UIMemoryURI,
		Name:        "nektar_memory_a2ui",
		Title:       "Nektar Memory A2UI v1.0 Surface",
		Description: "Declarative A2UI v1.0 layout template for Context and Public AI memories across all Spaces.",
		MIMEType:    uisurface.A2UIMimeType,
	}, func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{
				URI:      req.Params.URI,
				MIMEType: uisurface.A2UIMimeType,
				Text:     uisurface.MemoryLayoutTemplateJSON(),
			}},
		}, nil
	})

	srv.AddResource(&mcp.Resource{
		URI:         uisurface.A2UIVaultURI,
		Name:        "nektar_vault_a2ui",
		Title:       "Nektar Vault A2UI v1.0 Surface",
		Description: "Declarative A2UI v1.0 layout template for isolated Vault secret handles.",
		MIMEType:    uisurface.A2UIMimeType,
	}, func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{
				URI:      req.Params.URI,
				MIMEType: uisurface.A2UIMimeType,
				Text:     uisurface.VaultLayoutTemplateJSON(),
			}},
		}, nil
	})

	srv.AddResource(&mcp.Resource{
		URI:         uisurface.MCPAppURI,
		Name:        "nektar_memory_app",
		Title:       "Nektar Memory & Vault App",
		Description: "Interactive Memory (Context · Public) and Vault surface across all Spaces.",
		MIMEType:    uisurface.MCPAppMimeType,
		Meta: mcp.Meta{
			"ui": map[string]any{"prefersBorder": false},
		},
	}, func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{
				URI:      req.Params.URI,
				MIMEType: uisurface.MCPAppMimeType,
				Text:     uisurface.MemoryAppHTML(),
			}},
		}, nil
	})
}

func formatUniversalUIToolResult(op string, out any) (*mcp.CallToolResult, any, error) {
	if strings.EqualFold(strings.TrimSpace(op), "vault.reveal") {
		redacted := map[string]any{
			"ok":               false,
			"redactedForModel": true,
			"error":            "ERR_VAULT_PROTECTED: Vault secret reveal is strictly unavailable over MCP tools",
		}
		b, _ := json.Marshal(redacted)
		return &mcp.CallToolResult{
			Content:           []mcp.Content{&mcp.TextContent{Text: string(b)}},
			StructuredContent: redacted,
			IsError:           true,
		}, nil, nil
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, nil, err
	}
	res := &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: string(b)},
		},
		StructuredContent: out,
	}
	if feed, ok := out.(*uisurface.MemoryFeedResult); ok {
		res.Meta = mcp.Meta(uisurface.DualToolMeta(false))
		res.Content = append(res.Content, &mcp.EmbeddedResource{
			Resource: &mcp.ResourceContents{
				URI:      uisurface.A2UIMemoryURI + "/state",
				MIMEType: uisurface.A2UIMimeType,
				Text:     uisurface.BuildMemoryDataModelJSON(feed),
			},
		})
	}
	return res, nil, nil
}

func execSpacesUIRPC(ctx context.Context, app *service.App, clientID string, rawRPC map[string]any) (*mcp.CallToolResult, any, error) {
	var req uisurface.RPCRequest
	if len(rawRPC) > 0 {
		b, _ := json.Marshal(rawRPC)
		_ = json.Unmarshal(b, &req)
	}
	// MCP tool calls come from AI agent sessions and must NEVER receive owner Vault reveal privileges.
	req.IsOwner = false
	if strings.TrimSpace(clientID) == "" {
		req.Caller = "mcp"
	} else {
		req.Caller = strings.TrimSpace(clientID)
	}
	out, err := uisurface.Dispatch(ctx, app, req)
	if err != nil {
		return nil, nil, err
	}
	return formatUniversalUIToolResult(req.Op, out)
}

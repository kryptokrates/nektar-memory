package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kryptokrates/nektar-memory/internal/dock"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/kryptokrates/nektar-memory/internal/service"

	"github.com/kryptokrates/nektar-core/sysutil"
)

// Server serves the headless universal REST API, Streamable HTTP MCP (`/mcp`), and SSE live feed (`/events`)
// for nektar-memory.
type Server struct {
	App            *service.App
	Version        string
	AuthToken      string
	mux            *http.ServeMux
	etagHandler    http.Handler
	uiSessions     sync.Map
	mcpServers     sync.Map
	lastClientEvt  sync.Map
}

func (s *Server) publishEvent(topic, kind string, payload any) {
	if s == nil || s.App == nil || s.App.Bus == nil {
		return
	}
	s.App.Bus.Publish(topic, kind, payload)
}

func (s *Server) publishClientActivity(topic, kind, client string, extra map[string]any) {
	if s == nil || s.App == nil || s.App.Bus == nil {
		return
	}
	key := topic + "|" + strings.ToLower(strings.TrimSpace(client))
	now := time.Now().UnixMilli()
	if prev, ok := s.lastClientEvt.Load(key); ok {
		if prevMs, ok2 := prev.(int64); ok2 && now-prevMs < 1000 {
			return
		}
	}
	s.lastClientEvt.Store(key, now)
	payload := map[string]any{"client": client, "atUnix": now / 1000}
	for k, v := range extra {
		payload[k] = v
	}
	s.App.Bus.Publish(topic, kind, payload)
}

// New constructs the hardened headless HTTP/MCP server backed by app.
// On persistent live networks (`main`, `testnet`, `regtest`) or when `NEKTAR_MEMORY_TOKEN` is set,
// bearer token authentication is enforced automatically (using `<dataDir>/http-token`, mode 0600).
func New(app *service.App, version string) *Server {
	if version == "" {
		version = "0.2.0"
	}
	tok := resolveOrCreateAuthToken(app)
	s := &Server{
		App:       app,
		Version:   version,
		AuthToken: tok,
		mux:       http.NewServeMux(),
	}
	s.registerRoutes()
	s.etagHandler = sysutil.WithHeldAnswersETag(s.mux)
	return s
}

func resolveOrCreateAuthToken(app *service.App) string {
	for _, k := range []string{"NEKTAR_MEMORY_TOKEN", "NEKTAR_HTTP_TOKEN"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	if app == nil || app.Network == "memory" || strings.TrimSpace(app.DataDir) == "" {
		return ""
	}
	tokPath := filepath.Join(app.DataDir, "http-token")
	if raw, err := os.ReadFile(tokPath); err == nil {
		if t := strings.TrimSpace(string(raw)); t != "" {
			return t
		}
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	tok := hex.EncodeToString(buf)
	_ = os.MkdirAll(app.DataDir, 0o700)
	if err := os.WriteFile(tokPath, []byte(tok+"\n"), 0o600); err == nil {
		_ = sysutil.HardenSecretFileACL(tokPath)
	}
	return tok
}

func (s *Server) mcpServerForClient(clientID string) *mcp.Server {
	cid := strings.TrimSpace(clientID)
	if cid == "" {
		cid = "mcp"
	}
	if cached, ok := s.mcpServers.Load(cid); ok {
		if srv, ok2 := cached.(*mcp.Server); ok2 && srv != nil {
			return srv
		}
	}
	srv := NewMCPServerForClient(s.App, s.Version, cid)
	actual, _ := s.mcpServers.LoadOrStore(cid, srv)
	return actual.(*mcp.Server)
}

func (s *Server) registerRoutes() {
	mcpHandler := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		cid := ""
		if r != nil {
			cid = strings.TrimSpace(r.Header.Get("X-Nektar-Client"))
		}
		return s.mcpServerForClient(cid)
	}, &mcp.StreamableHTTPOptions{Stateless: true})
	s.mux.Handle("/mcp", mcpHandler)

	s.registerSpaceAndCoreRoutes()
	s.registerILangAndDoorRoutes()
	s.mux.HandleFunc("GET /v1/wallet", s.handleWalletSummary)
	s.mux.HandleFunc("GET /events", s.handleEventsSSE)
	s.registerSyncAndHygieneRoutes()
	s.registerSpaceTreeRoutes()
	s.registerTodoRoutes()
	s.registerUXRoutes()
	s.registerRPCRoutes()

	s.mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"service": "nektar-memory",
			"mode":    "headless",
			"version": s.Version,
			"mcp":     "/mcp",
			"health":  "/v1/health",
		})
	})
}

func (s *Server) registerSpaceAndCoreRoutes() {
	s.mux.HandleFunc("GET /v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /v1/dock/grants", s.handleDockGrants)
	s.mux.HandleFunc("POST /v1/dock/grants", s.handleSetDockGrant)
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /readyz", s.handleReadyz)
	s.mux.HandleFunc("GET /v1/spaces", s.handleListSpaces)
	s.mux.HandleFunc("POST /v1/spaces", s.handleCreateSpace)
	s.mux.HandleFunc("GET /v1/spaces/{space}/notes", s.handleListSpaceNotes)
	s.mux.HandleFunc("GET /v1/spaces/{space}/commits", s.handleSpaceLog)
	s.mux.HandleFunc("GET /v1/spaces/{space}/branches", s.handleSpaceBranches)
	s.mux.HandleFunc("GET /v1/spaces/{space}/diff", s.handleSpaceDiff)
	s.mux.HandleFunc("GET /v1/spaces/{space}/read", s.handleSpaceRead)
	s.mux.HandleFunc("GET /v1/spaces/{space}/tags", s.handleSpaceTags)
	s.mux.HandleFunc("POST /v1/spaces/{space}/state", s.handleSetSpaceState)
	s.mux.HandleFunc("POST /v1/spaces/{space}/anchor", s.handleAnchorSpace)
	s.mux.HandleFunc("GET /v1/spaces/{space}/export", s.handleExportSpace)
	s.mux.HandleFunc("GET /v1/spaces/{space}/markdown", s.handleExportMarkdown)
	s.mux.HandleFunc("GET /v1/spaces/{space}/graph", s.handleSpaceGraph)
	s.mux.HandleFunc("GET /v1/spaces/{space}/connections", s.handleNoteConnections)
	s.mux.HandleFunc("POST /v1/spaces/{space}/keyring", s.handleIssueSpaceKeyRing)
	s.mux.HandleFunc("POST /v1/spaces/{space}/rotate-epoch", s.handleRotateSpaceEpoch)

	s.mux.HandleFunc("POST /v1/remember", s.handleRemember)
	s.mux.HandleFunc("POST /v1/recall", s.handleRecall)
	s.mux.HandleFunc("POST /v1/ground", s.handleGround)
	s.mux.HandleFunc("POST /v1/import", s.handleImport)
	s.mux.HandleFunc("POST /v1/ingest", s.handleIngest)

	s.mux.HandleFunc("POST /v1/hooks/event", s.handleHookEvent)
	s.mux.HandleFunc("POST /v1/hooks/trace", s.handleHookAppendTrace)
	s.mux.HandleFunc("POST /v1/hooks/autocapture", s.handleHookAutoCapture)
	s.mux.HandleFunc("GET /v1/sessions", s.handleListSessions)
	s.mux.HandleFunc("GET /v1/sessions/{id}", s.handleGetSession)
	s.mux.HandleFunc("POST /v1/sessions/capture", s.handleCaptureSession)
	s.mux.HandleFunc("POST /v1/sessions/{id}/promote", s.handlePromoteSession)
	s.mux.HandleFunc("POST /v1/sessions/{id}/auto-promote", s.handleAutoPromoteSession)
	s.mux.HandleFunc("DELETE /v1/sessions/{id}", s.handleDeleteSession)

	s.mux.HandleFunc("GET /v1/traces", s.handleListTraces)
	s.mux.HandleFunc("POST /v1/traces/compact", s.handleTraceCompact)
	s.mux.HandleFunc("GET /v1/access-log", s.handleAccessLog)
	s.mux.HandleFunc("GET /v1/dock/clients", s.handleDockClients)
	s.mux.HandleFunc("POST /v1/dock/apply", s.handleDockApply)

	s.mux.HandleFunc("POST /v1/verify", s.handleVerify)
	s.mux.HandleFunc("POST /v1/verify/archive", s.handleVerifyArchive)
	s.mux.HandleFunc("GET /v1/verify/workspace", s.handleVerifyWorkspace)
	s.mux.HandleFunc("POST /v1/verify/workspace", s.handleVerifyWorkspace)
	s.mux.HandleFunc("POST /v1/share", s.handleShare)
	s.mux.HandleFunc("POST /v1/share/preview", s.handleSharePreview)
	s.mux.HandleFunc("POST /v1/adopt", s.handleAdoptMemoryPacket)
	s.mux.HandleFunc("GET /v1/grace", s.handleListGraceUndo)
	s.mux.HandleFunc("POST /v1/grace/undo", s.handleGraceUndo)
	s.mux.HandleFunc("GET /v1/stats/impact", s.handleWorkImpactStats)
	s.mux.HandleFunc("GET /v1/stats/failures", s.handleFailureMatrix)

	s.mux.HandleFunc("GET /v1/judge/status", s.handleJudgeStatus)
	s.mux.HandleFunc("GET /v1/judge/rules", s.handleJudgeRules)
	s.mux.HandleFunc("POST /v1/judge/policy-gate", s.handleJudgePolicyGate)
	s.mux.HandleFunc("POST /v1/judge/sync-facts", s.handleJudgeSyncFacts)
	s.mux.HandleFunc("POST /v1/judge/adjudicate", s.handleJudgeAdjudicate)
	s.mux.HandleFunc("POST /v1/materialize", s.handleMaterialize)
}

func (s *Server) registerILangAndDoorRoutes() {
	s.mux.HandleFunc("POST /v1/vault/items/list", s.handleVaultItemsList)
	s.mux.HandleFunc("POST /v1/vault/items/read", s.handleVaultItemsRead)
	s.mux.HandleFunc("POST /v1/vault/items/save", s.handleVaultItemsSave)
	s.mux.HandleFunc("POST /v1/vault/items/unlock", s.handleVaultItemsUnlock)
	s.mux.HandleFunc("POST /v1/spaces/{space}/proof-overlay", s.handleSpaceProofOverlay)

	s.mux.HandleFunc("GET /v1/ilang/manifest", s.handleILangManifest)
	s.mux.HandleFunc("GET /v1/ilang/runtime", s.handleILangRuntime)
	s.mux.HandleFunc("GET /v1/ilang/full", s.handleILangFull)
	s.mux.HandleFunc("GET /v1/ilang/lookup", s.handleILangLookup)
	s.mux.HandleFunc("GET /v1/ilang/soul", s.handleILangSoul)
	s.mux.HandleFunc("GET /v1/ilang/source-book", s.handleILangSourceBook)
	s.mux.HandleFunc("POST /v1/ilang/validate", s.handleILangValidate)
	s.mux.HandleFunc("POST /v1/ilang/fv5", s.handleILangFV5)
	s.mux.HandleFunc("GET /v1/brain/boot", s.handleBrainBoot)
	s.mux.HandleFunc("GET /v1/brain/paste", s.handleBrainPaste)
	s.mux.HandleFunc("POST /v1/brain/handoff-review", s.handleBrainHandoffReview)
	s.mux.HandleFunc("POST /v1/brain/sign-handoff", s.handleBrainSignHandoff)
	s.mux.HandleFunc("POST /v1/brain/handoff-close", s.handleBrainHandoffClose)
	s.mux.HandleFunc("POST /v1/brain/confirm-exclude", s.handleBrainConfirmExclude)
	s.mux.HandleFunc("POST /v1/brain/consolidate", s.handleBrainConsolidate)

	s.mux.HandleFunc("GET /v1/doors/{space}", s.handleDoorsStatus)
	s.mux.HandleFunc("POST /v1/doors/{space}/import", s.handleDoorsImport)
	s.mux.HandleFunc("POST /v1/doors/{space}/harvest", s.handleDoorsHarvest)
	s.mux.HandleFunc("POST /v1/doors/{space}/add", s.handleDoorsAdd)
	s.mux.HandleFunc("POST /v1/doors/{space}/unlock", s.handleDoorsUnlock)
	s.mux.HandleFunc("POST /v1/doors/{space}/enroll", s.handleDoorsEnroll)
	s.mux.HandleFunc("POST /v1/doors/{space}/revoke", s.handleDoorsRevoke)
	s.mux.HandleFunc("GET /v1/logs/{space}", s.handleLogsSummary)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
}

func (s *Server) handleDockGrants(w http.ResponseWriter, _ *http.Request) {
	grants := map[string]service.ClientSpaceGrant{}
	if s.App != nil {
		grants = s.App.ListClientSpaceGrants()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "grants": grants})
}

func (s *Server) handleSetDockGrant(w http.ResponseWriter, r *http.Request) {
	if s.App == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("index unavailable"))
		return
	}
	var req struct {
		ClientID string   `json:"clientId"`
		Spaces   []string `json:"spaces"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	g, err := s.App.SetClientSpaceGrant(req.ClientID, req.Spaces)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	s.publishEvent("dock", "grant_updated", map[string]any{"client": req.ClientID})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "grant": g, "grants": s.App.ListClientSpaceGrants()})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	pub := ""
	if s.App.Port != nil {
		pub = s.App.Port.IdentityPubHex()
	}
	var canonPin map[string]any
	if cm, err := ilangManifestSummary(); err == nil {
		canonPin = cm
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"app":          "nektar-memory",
		"version":      s.Version,
		"network":      s.App.Network,
		"identityPub":  pub,
		"dataDir":      s.App.DataDir,
		"sessionCount": s.App.Index.CountSessions(r.Context(), ""),
		"judge":        s.App.Judge.Health(r.Context()),
		"ilangCanon":   canonPin,
	})
}

func (s *Server) handleSpaceLog(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	branch := strings.TrimSpace(r.URL.Query().Get("branch"))
	commits, err := s.App.Engine.RepoLog(r.Context(), space, branch, 50)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"space": space, "commits": commits})
}

func (s *Server) handleSpaceBranches(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	branches, err := s.App.ListSpaceBranches(space)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"space": space, "count": len(branches), "branches": branches})
}

func (s *Server) handleSpaceDiff(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	from := strings.TrimSpace(r.URL.Query().Get("from"))
	to := strings.TrimSpace(r.URL.Query().Get("to"))
	changes, err := s.App.DiffSpaceWithText(r.Context(), space, from, to, false)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"space": space, "from": from, "to": to, "count": len(changes), "changes": changes})
}

func (s *Server) handleSpaceRead(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	branch := strings.TrimSpace(r.URL.Query().Get("branch"))
	atCommit := strings.TrimSpace(r.URL.Query().Get("atCommit"))
	relPath := strings.TrimSpace(r.URL.Query().Get("path"))
	view, err := s.App.ReadSpaceFile(r.Context(), space, branch, atCommit, relPath, false)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleSpaceTags(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	tags, err := s.App.Engine.ListTags(space)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"space": space, "count": len(tags), "tags": tags})
}

func (s *Server) handleSetSpaceState(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	var body struct {
		State string `json:"state"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.App.Index.SetSpaceState(r.Context(), space, body.State); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	s.publishEvent("spaces", "state_updated", map[string]any{"space": space, "state": body.State})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "space": space, "state": body.State})
}

func (s *Server) handleAnchorSpace(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	batch, err := s.App.Engine.AnchorShard(r.Context(), space)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "anchor": batch})
}

func (s *Server) handleExportSpace(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	branch := strings.TrimSpace(r.URL.Query().Get("branch"))
	incPriv := r.URL.Query().Get("includePrivate") == "1" || r.URL.Query().Get("includePrivate") == "true"
	dataBytes, _, err := s.App.ExportSpaceArchive(r.Context(), space, branch, "owner", incPriv)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.nektar-space.json"`, filepath.Base(space)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(dataBytes) //nolint:gosec // JSON bundle payload with nosniff and attachment disposition
}

func (s *Server) handleExportMarkdown(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	branch := strings.TrimSpace(r.URL.Query().Get("branch"))
	md, err := s.App.ExportFlatMarkdown(r.Context(), space, branch)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(md) //nolint:gosec // plain Markdown export with nosniff
}

// handleRemember, handleRecall, and handleIngest are implemented in ux_http.go.

func (s *Server) handleGround(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Claims               []receipt.Claim          `json:"claims"`
		AllowUnanchoredDraft bool                     `json:"allowUnanchoredDraft"`
		AutoAnchor           bool                     `json:"autoAnchor"`
		SweepScope           *service.SweepScopeInput `json:"sweepScope,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	clientID := firstNonEmptyMCP(strings.TrimSpace(r.Header.Get("X-Nektar-Client")), "http")
	res, err := s.App.GroundedAnswerWithSweep(r.Context(), service.GroundedAnswerWithSweepRequest{
		ClientID:             clientID,
		Principal:            guard.Principal{Type: "Agent", ID: "http", Level: memengine.DefaultPrivateNoteLevel},
		Claims:               in.Claims,
		AllowUnanchoredDraft: in.AllowUnanchoredDraft,
		AutoAnchor:           in.AutoAnchor,
		SweepScope:           in.SweepScope,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Source string `json:"source"`
		Space  string `json:"space"`
		DryRun bool   `json:"dryRun"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	rep, err := s.App.ImportSource(r.Context(), in.Source, in.Space, in.DryRun)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

// handleIngest is implemented in ux_http.go; handleListTraces and handleTraceCompact live in sessions_graph_http.go.

func (s *Server) handleAccessLog(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	logs, err := s.App.Index.ListAccessLog(r.Context(), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": logs})
}

func (s *Server) handleDockClients(w http.ResponseWriter, r *http.Request) {
	home, _ := os.UserHomeDir()
	statuses := dock.DetectAll(home)
	if s.App != nil && s.App.Index != nil {
		if sigs, err := s.App.Index.ClientSignals(r.Context()); err == nil && len(sigs) > 0 {
			byID := make(map[string]memindex.ClientSignal, len(sigs))
			for _, sig := range sigs {
				byID[sig.Client] = sig
			}
			for i := range statuses {
				if sig, ok := byID[statuses[i].ID]; ok {
					statuses[i].LastSeenAt = sig.LastSeenAt
					statuses[i].Calls = sig.Sessions
					statuses[i].Health = dock.RecomputeClientHealth(statuses[i])
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": statuses})
}

func (s *Server) handleDockApply(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Clients    []string `json:"clients"`
		ProjectDir string   `json:"projectDir"`
		Uninstall  bool     `json:"uninstall"`
		DryRun     bool     `json:"dryRun"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	home, _ := os.UserHomeDir()
	exe, _ := os.Executable()
	opts := dock.Options{Home: home, ExePath: exe, Dry: in.DryRun, Uninstall: in.Uninstall}
	if strings.TrimSpace(in.ProjectDir) != "" {
		res := dock.ApplyProjectMemory(in.ProjectDir, opts)
		s.publishEvent("dock", "applied", map[string]any{"projectDir": in.ProjectDir})
		writeJSON(w, http.StatusOK, map[string]any{"results": []dock.ApplyResult{res}})
		return
	}
	results := dock.Apply(opts, in.Clients)
	s.publishEvent("dock", "applied", map[string]any{"clients": in.Clients})
	writeJSON(w, http.StatusOK, map[string]any{"results": results})
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token    string `json:"token"`
		Markdown string `json:"markdown"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if strings.TrimSpace(in.Markdown) != "" {
		res, err := s.App.VerifyMarkdownFile(r.Context(), []byte(in.Markdown))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
		return
	}
	var (
		res *service.VerifyResult
		err error
	)
	if strings.TrimSpace(r.Header.Get(judgebridge.HeaderNoCompanionForward)) == "1" {
		res, err = s.App.VerifyTokenLocalOnly(r.Context(), in.Token)
	} else {
		res, err = s.App.VerifyToken(r.Context(), in.Token)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleVerifyArchive(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.App.VerifyJSONBytes(r.Context(), raw)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleJudgeStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.App.Judge.Health(r.Context()))
}

func (s *Server) handleJudgePolicyGate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled     bool   `json:"enabled"`
		PolicyShard string `json:"policyShard"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	health, err := s.App.SetJudgePolicyGate(r.Context(), in.Enabled, in.PolicyShard)
	if err != nil {
		status := http.StatusInternalServerError
		if strings.Contains(strings.ToLower(err.Error()), "cannot be disabled") {
			status = http.StatusForbidden
		}
		writeErr(w, status, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"policyGate":  s.App.Judge.PolicyGateEnabled(),
		"policyShard": s.App.Judge.PolicyShard(),
		"judge":       health,
	})
}

func (s *Server) handleJudgeSyncFacts(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Space    string `json:"space"`
		FilePath string `json:"filePath"`
		Shard    string `json:"shard"`
		Anchor   bool   `json:"anchor"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, extracted, err := s.App.SyncMarkdownFactsToJudgeExt(r.Context(), in.Space, in.FilePath, in.Shard, in.Anchor)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "extracted": extracted, "result": res})
}

func (s *Server) handleJudgeAdjudicate(w http.ResponseWriter, r *http.Request) {
	var req judgebridge.AdjudicateRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.App.Judge.Adjudicate(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleWalletSummary(w http.ResponseWriter, _ *http.Request) {
	bal := s.App.Port.BalanceSats()
	addr, _ := s.App.Port.FundAddress()
	writeJSON(w, http.StatusOK, map[string]any{
		"network":     s.App.Network,
		"identityPub": s.App.Port.IdentityPubHex(),
		"address":     addr,
		"balanceSats": bal,
	})
}

func (s *Server) handleEventsSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	_, _ = fmt.Fprintf(w, "event: connected\ndata: {\"app\":\"nektar-memory\"}\n\n")
	flusher.Flush()

	if s.App.Bus == nil {
		<-r.Context().Done()
		return
	}
	sub := s.App.Bus.Subscribe([]string{"*"}, 32)
	defer sub.Close()
	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			_, _ = fmt.Fprintf(w, ": keepalive\n\n")
			flusher.Flush()
		case ev, ok := <-sub.Events():
			if !ok {
				return
			}
			b, _ := json.Marshal(ev)
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Topic, string(b))
			flusher.Flush()
		}
	}
}

package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"

	"github.com/kryptokrates/nektar-memory/internal/dock"
	"github.com/kryptokrates/nektar-memory/internal/ingest"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

// Server serves the headless universal REST API, Streamable HTTP MCP (`/mcp`), and SSE live feed (`/events`)
// for nektar-memory.
type Server struct {
	App       *service.App
	Version   string
	AuthToken string
	mux       *http.ServeMux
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
		_ = core.HardenSecretFileACL(tokPath)
	}
	return tok
}

// isExplicitlyAllowedOrigin reports whether origin is a local desktop plugin scheme (`app://*` or
// `capacitor://localhost`, which browsers forbid web pages from forging and which still require local
// Bearer token authentication) or is explicitly opted in via NEKTAR_ALLOWED_ORIGINS.
func isExplicitlyAllowedOrigin(origin string) bool {
	orig := strings.TrimSpace(origin)
	if orig == "" {
		return false
	}
	low := strings.ToLower(orig)
	if strings.HasPrefix(low, "app://") || low == "capacitor://localhost" {
		return true
	}
	raw := strings.TrimSpace(os.Getenv("NEKTAR_ALLOWED_ORIGINS"))
	if raw == "" {
		return false
	}
	for _, entry := range strings.Split(raw, ",") {
		if cand := strings.TrimSpace(entry); cand != "" && strings.EqualFold(orig, cand) {
			return true
		}
	}
	return false
}

func isAllowedLocalClientOrigin(origin, reqHost string) bool {
	orig := strings.TrimSpace(origin)
	if orig == "" {
		return true
	}
	if isExplicitlyAllowedOrigin(orig) {
		return true
	}
	u, err := url.Parse(orig)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, reqHost)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Nektar-Memory-Version", s.Version)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" && isAllowedLocalClientOrigin(origin, r.Host) {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Nektar-Token, X-Nektar-CSRF")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	if !s.checkAuthAndCSRF(w, r) {
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) checkAuthAndCSRF(w http.ResponseWriter, r *http.Request) bool {
	p := r.URL.Path
	// Public read-only health/readiness probes.
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if p == "/" || p == "/v1/health" || p == "/healthz" || p == "/readyz" {
			return true
		}
	}
	// 1. Browser cross-origin / CSRF defense on state-mutating requests.
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	explicitOrigin := isExplicitlyAllowedOrigin(origin)
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
		sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
		if (sfs == "cross-site" || sfs == "same-site") && !explicitOrigin {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "cross-site request blocked"})
			return false
		}
		if origin != "" && !isAllowedLocalClientOrigin(origin, r.Host) {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "cross-origin request blocked"})
			return false
		}
		if sfs != "" && r.Header.Get("Authorization") == "" && r.Header.Get("X-Nektar-Token") == "" && p != "/mcp" {
			if strings.TrimSpace(r.Header.Get("X-Nektar-CSRF")) != "1" {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "missing X-Nektar-CSRF: 1 header"})
				return false
			}
		}
	}
	// 2. Bearer / X-Nektar-Token check when authentication is active.
	if s.AuthToken == "" {
		return true
	}
	got := strings.TrimSpace(r.Header.Get("X-Nektar-Token"))
	if got == "" {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			got = strings.TrimSpace(auth[7:])
		}
	}
	if len(got) != len(s.AuthToken) || subtle.ConstantTimeCompare([]byte(got), []byte(s.AuthToken)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized: provide Authorization: Bearer <http-token>"})
		return false
	}
	return true
}

func (s *Server) registerRoutes() {
	mcpSrv := NewMCPServer(s.App, s.Version)
	mcpHandler := mcp.NewStreamableHTTPHandler(func(_ *http.Request) *mcp.Server {
		return mcpSrv
	}, &mcp.StreamableHTTPOptions{Stateless: true})
	s.mux.Handle("/mcp", mcpHandler)

	s.mux.HandleFunc("GET /v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /v1/dock/grants", s.handleDockGrants)
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /readyz", s.handleReadyz)
	s.mux.HandleFunc("GET /v1/spaces", s.handleListSpaces)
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

	s.mux.HandleFunc("POST /v1/remember", s.handleRemember)
	s.mux.HandleFunc("POST /v1/recall", s.handleRecall)
	s.mux.HandleFunc("POST /v1/ground", s.handleGround)
	s.mux.HandleFunc("POST /v1/import", s.handleImport)
	s.mux.HandleFunc("POST /v1/ingest", s.handleIngest)

	s.mux.HandleFunc("POST /v1/hooks/trace", s.handleHookAppendTrace)
	s.mux.HandleFunc("POST /v1/hooks/autocapture", s.handleHookAutoCapture)
	s.mux.HandleFunc("GET /v1/sessions", s.handleListSessions)
	s.mux.HandleFunc("GET /v1/sessions/{id}", s.handleGetSession)
	s.mux.HandleFunc("POST /v1/sessions/capture", s.handleCaptureSession)
	s.mux.HandleFunc("POST /v1/sessions/{id}/promote", s.handlePromoteSession)
	s.mux.HandleFunc("POST /v1/sessions/{id}/auto-promote", s.handleAutoPromoteSession)
	s.mux.HandleFunc("DELETE /v1/sessions/{id}", s.handleDeleteSession)

	s.mux.HandleFunc("GET /v1/traces", s.handleListTraces)
	s.mux.HandleFunc("GET /v1/access-log", s.handleAccessLog)
	s.mux.HandleFunc("GET /v1/dock/clients", s.handleDockClients)
	s.mux.HandleFunc("POST /v1/dock/apply", s.handleDockApply)

	s.mux.HandleFunc("POST /v1/verify", s.handleVerify)
	s.mux.HandleFunc("POST /v1/verify/archive", s.handleVerifyArchive)
	s.mux.HandleFunc("GET /v1/verify/workspace", s.handleVerifyWorkspace)
	s.mux.HandleFunc("POST /v1/verify/workspace", s.handleVerifyWorkspace)
	s.mux.HandleFunc("POST /v1/share", s.handleShare)
	s.mux.HandleFunc("POST /v1/share/preview", s.handleSharePreview)
	s.mux.HandleFunc("POST /v1/pr/proof", s.handlePRProof)
	s.mux.HandleFunc("POST /v1/pr/verify", s.handlePRVerify)
	s.mux.HandleFunc("POST /v1/adopt", s.handleAdoptProofCard)
	s.mux.HandleFunc("GET /v1/grace", s.handleListGraceUndo)
	s.mux.HandleFunc("POST /v1/grace/undo", s.handleGraceUndo)
	s.mux.HandleFunc("GET /v1/stats/impact", s.handleWorkImpactStats)

	s.mux.HandleFunc("GET /v1/judge/status", s.handleJudgeStatus)
	s.mux.HandleFunc("GET /v1/judge/rules", s.handleJudgeRules)
	s.mux.HandleFunc("POST /v1/judge/policy-gate", s.handleJudgePolicyGate)
	s.mux.HandleFunc("POST /v1/judge/sync-facts", s.handleJudgeSyncFacts)
	s.mux.HandleFunc("POST /v1/judge/adjudicate", s.handleJudgeAdjudicate)

	s.mux.HandleFunc("POST /v1/materialize", s.handleMaterialize)

	// Authenticated JSON APIs consumed by optional local desktop/editor plugins (zero standalone browser UI)
	s.mux.HandleFunc("POST /v1/vault/items/list", s.handleVaultItemsList)
	s.mux.HandleFunc("POST /v1/vault/items/read", s.handleVaultItemsRead)
	s.mux.HandleFunc("POST /v1/vault/items/save", s.handleVaultItemsSave)
	s.mux.HandleFunc("POST /v1/vault/items/unlock", s.handleVaultItemsUnlock)
	s.mux.HandleFunc("POST /v1/spaces/{space}/proof-overlay", s.handleSpaceProofOverlay)

	// 100% offline MIT iLang canon, validators, deterministic f_v5, and Mem-Forever brain endpoints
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

	// Cryptographic Doors (bsecret:// + borg + 256-bit SMT + Robot Judge JIT Gate) & RFC 6962 L80 blogs summaries
	s.mux.HandleFunc("GET /v1/doors/{space}", s.handleDoorsStatus)
	s.mux.HandleFunc("POST /v1/doors/{space}/import", s.handleDoorsImport)
	s.mux.HandleFunc("POST /v1/doors/{space}/harvest", s.handleDoorsHarvest)
	s.mux.HandleFunc("POST /v1/doors/{space}/add", s.handleDoorsAdd)
	s.mux.HandleFunc("POST /v1/doors/{space}/unlock", s.handleDoorsUnlock)
	s.mux.HandleFunc("POST /v1/doors/{space}/enroll", s.handleDoorsEnroll)
	s.mux.HandleFunc("POST /v1/doors/{space}/revoke", s.handleDoorsRevoke)
	s.mux.HandleFunc("GET /v1/logs/{space}", s.handleLogsSummary)

	s.mux.HandleFunc("GET /v1/wallet", s.handleWalletSummary)
	s.mux.HandleFunc("GET /events", s.handleEventsSSE)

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

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
}

func (s *Server) handleDockGrants(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "grants": map[string]any{}})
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

func (s *Server) handleListSpaces(w http.ResponseWriter, r *http.Request) {
	repos, err := s.App.Engine.ListRepos(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	states, _ := s.App.Index.ListSpaceStates(r.Context())
	type spaceItem struct {
		memengine.RepoSummary
		State string `json:"state"`
	}
	out := make([]spaceItem, 0, len(repos))
	for _, rp := range repos {
		st := states[rp.Repo]
		if st == "" {
			st = "active"
		}
		out = append(out, spaceItem{RepoSummary: rp, State: st})
	}
	writeJSON(w, http.StatusOK, map[string]any{"spaces": out})
}

func (s *Server) handleListSpaceNotes(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	branch := strings.TrimSpace(r.URL.Query().Get("branch"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 50
	}
	items, err := s.App.Recall(r.Context(), service.RecallOptions{
		Space:                space,
		Query:                q,
		Branch:               branch,
		Limit:                limit,
		AllowUnanchoredDraft: true,
		IncludeLocked:        true,
		OwnerView:            true,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"space": space, "notes": items})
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
	zipBytes, _, err := s.App.ExportSpaceArchive(r.Context(), space, branch, "owner", incPriv)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.nektar-space.zip"`, filepath.Base(space)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(zipBytes)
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
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(md)
}

func (s *Server) handleRemember(w http.ResponseWriter, r *http.Request) {
	var in memengine.RememberInput
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.App.Remember(r.Context(), "http", in)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRecall(w http.ResponseWriter, r *http.Request) {
	var opts service.RecallOptions
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&opts); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if opts.ClientID == "" {
		opts.ClientID = "http"
	}
	items, err := s.App.Recall(r.Context(), opts)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"count": len(items), "notes": items})
}

func (s *Server) handleGround(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Claims               []receipt.Claim `json:"claims"`
		AllowUnanchoredDraft bool            `json:"allowUnanchoredDraft"`
		AutoAnchor           bool            `json:"autoAnchor"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.App.Engine.GroundedAnswer(r.Context(), memengine.GroundedAnswerInput{
		Claims:               in.Claims,
		AllowUnanchoredDraft: in.AllowUnanchoredDraft || true,
		AutoAnchor:           in.AutoAnchor,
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

func (s *Server) handleIngest(w http.ResponseWriter, r *http.Request) {
	var req ingest.Request
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.App.Ingest(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListTraces(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.URL.Query().Get("space"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 50
	}
	var traces []memengine.TraceView
	if space != "" {
		traces, _ = s.App.Engine.ListSpaceTraceViews(r.Context(), space, false, limit, memengine.OwnerPrincipal())
	} else {
		spaces, _ := s.App.Engine.ListUserShards()
		for _, sh := range spaces {
			tv, err := s.App.Engine.ListSpaceTraceViews(r.Context(), sh, false, 20, memengine.OwnerPrincipal())
			if err == nil {
				traces = append(traces, tv...)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"traces": traces})
}

func (s *Server) handleAccessLog(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	logs, err := s.App.Index.ListAccessLog(r.Context(), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": logs})
}

func (s *Server) handleDockClients(w http.ResponseWriter, _ *http.Request) {
	home, _ := os.UserHomeDir()
	statuses := dock.DetectAll(home)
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
		writeJSON(w, http.StatusOK, map[string]any{"results": []dock.ApplyResult{res}})
		return
	}
	results := dock.Apply(opts, in.Clients)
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
	res, err := s.App.VerifyArchiveBytes(r.Context(), raw)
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
		writeErr(w, http.StatusInternalServerError, err)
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

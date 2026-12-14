package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"

	"github.com/kryptokrates/nektar-memory/internal/dock"
	"github.com/kryptokrates/nektar-memory/internal/ingest"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

// Server serves the universal REST API, Streamable HTTP MCP (`/mcp`), SSE live feed (`/events`),
// and embedded 3-tab Svelte 5 Console for nektar-memory.
type Server struct {
	App     *service.App
	Version string
	mux     *http.ServeMux
}

// New constructs the HTTP/MCP server backed by app.
func New(app *service.App, version string) *Server {
	if version == "" {
		version = "0.1.0"
	}
	s := &Server{
		App:     app,
		Version: version,
		mux:     http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Nektar-Memory-Version", s.Version)
	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	mcpSrv := NewMCPServer(s.App, s.Version)
	mcpHandler := mcp.NewStreamableHTTPHandler(func(_ *http.Request) *mcp.Server {
		return mcpSrv
	}, &mcp.StreamableHTTPOptions{Stateless: true})
	s.mux.Handle("/mcp", mcpHandler)

	s.mux.HandleFunc("GET /v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /v1/spaces", s.handleListSpaces)
	s.mux.HandleFunc("GET /v1/spaces/{space}/notes", s.handleListSpaceNotes)
	s.mux.HandleFunc("GET /v1/spaces/{space}/commits", s.handleSpaceLog)
	s.mux.HandleFunc("POST /v1/spaces/{space}/state", s.handleSetSpaceState)
	s.mux.HandleFunc("POST /v1/spaces/{space}/anchor", s.handleAnchorSpace)
	s.mux.HandleFunc("GET /v1/spaces/{space}/export", s.handleExportSpace)
	s.mux.HandleFunc("GET /v1/spaces/{space}/markdown", s.handleExportMarkdown)

	s.mux.HandleFunc("POST /v1/remember", s.handleRemember)
	s.mux.HandleFunc("POST /v1/recall", s.handleRecall)
	s.mux.HandleFunc("POST /v1/ground", s.handleGround)
	s.mux.HandleFunc("POST /v1/sync", s.handleSync)
	s.mux.HandleFunc("POST /v1/import", s.handleImport)
	s.mux.HandleFunc("POST /v1/ingest", s.handleIngest)

	s.mux.HandleFunc("GET /v1/traces", s.handleListTraces)
	s.mux.HandleFunc("GET /v1/access-log", s.handleAccessLog)
	s.mux.HandleFunc("GET /v1/dock/clients", s.handleDockClients)
	s.mux.HandleFunc("POST /v1/dock/apply", s.handleDockApply)

	s.mux.HandleFunc("POST /v1/verify", s.handleVerify)
	s.mux.HandleFunc("POST /v1/verify/archive", s.handleVerifyArchive)

	s.mux.HandleFunc("GET /v1/judge/status", s.handleJudgeStatus)
	s.mux.HandleFunc("POST /v1/judge/sync-facts", s.handleJudgeSyncFacts)
	s.mux.HandleFunc("POST /v1/judge/adjudicate", s.handleJudgeAdjudicate)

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
	s.mux.HandleFunc("POST /v1/brain/handoff-review", s.handleBrainHandoffReview)

	s.mux.HandleFunc("GET /v1/wallet", s.handleWalletSummary)
	s.mux.HandleFunc("GET /events", s.handleEventsSSE)

	// Embedded 3-tab Svelte 5 Console
	s.mux.Handle("/", uiHandler())
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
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
		"ok":          true,
		"app":         "nektar-memory",
		"version":     s.Version,
		"network":     s.App.Network,
		"identityPub": pub,
		"dataDir":     s.App.DataDir,
		"judge":       s.App.Judge.Health(r.Context()),
		"ilangCanon":  canonPin,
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

func (s *Server) handleSync(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Dir    string `json:"dir"`
		Space  string `json:"space"`
		Branch string `json:"branch"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if strings.TrimSpace(in.Dir) == "" {
		in.Dir = "."
	}
	rep, err := s.App.SyncWorkspace(r.Context(), in.Dir, in.Space, in.Branch)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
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
	res, err := s.App.VerifyToken(r.Context(), in.Token)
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

func (s *Server) handleJudgeSyncFacts(w http.ResponseWriter, r *http.Request) {
	var in struct {
		FilePath string `json:"filePath"`
		Shard    string `json:"shard"`
		Anchor   bool   `json:"anchor"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, extracted, err := s.App.SyncMarkdownFactsToJudge(r.Context(), in.FilePath, in.Shard, in.Anchor)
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

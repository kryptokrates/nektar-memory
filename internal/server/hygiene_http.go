package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/service"
	"github.com/kryptokrates/nektar-memory/internal/uisurface"
)

func (s *Server) registerSyncAndHygieneRoutes() {
	s.mux.HandleFunc("GET /v1/sync/spaces", s.handleSyncListSpaces)
	s.mux.HandleFunc("POST /v1/sync/export", s.handleSyncExportSpace)
	s.mux.HandleFunc("POST /v1/sync/import", s.handleSyncImportSpace)
	s.mux.HandleFunc("GET /v1/hygiene/summary", s.handleHygieneSummary)
	s.mux.HandleFunc("GET /v1/vault/audit", s.handleVaultAuditList)
}

func (s *Server) handleListSpaces(w http.ResponseWriter, r *http.Request) {
	repos, err := s.App.Engine.ListRepos(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	states, _ := s.App.Index.ListSpaceStates(r.Context())
	counts := s.App.AllSpaceCounts(r.Context())
	type spaceItem struct {
		memengine.RepoSummary
		State      string `json:"state"`
		NoteCount  int    `json:"noteCount"`
		TraceCount int    `json:"traceCount"`
	}
	seen := make(map[string]bool, len(repos)+len(states)+1)
	out := make([]spaceItem, 0, len(repos)+len(states)+1)
	for _, rp := range repos {
		seen[rp.Repo] = true
		st := states[rp.Repo]
		if st == "" {
			st = "active"
		}
		cnt := counts[rp.Repo]
		out = append(out, spaceItem{
			RepoSummary: rp,
			State:       st,
			NoteCount:   cnt.NoteCount,
			TraceCount:  cnt.TraceCount,
		})
	}
	var extraNames []string
	for sp := range states {
		if sp != "" && !seen[sp] && !memengine.IsSystemShard(sp) && !strings.EqualFold(sp, "brain") {
			seen[sp] = true
			extraNames = append(extraNames, sp)
		}
	}
	if !seen[memengine.PersonalSpace] {
		extraNames = append(extraNames, memengine.PersonalSpace)
	}
	slices.Sort(extraNames)
	for _, sp := range extraNames {
		st := states[sp]
		if st == "" {
			st = "active"
		}
		cnt := counts[sp]
		out = append(out, spaceItem{
			RepoSummary: memengine.RepoSummary{Repo: sp},
			State:       st,
			NoteCount:   cnt.NoteCount,
			TraceCount:  cnt.TraceCount,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"spaces": out})
}

func normalizeCreatedSpaceName(raw string) (string, error) {
	s := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	s = strings.Trim(s, "/")
	if s == "" {
		return "", errors.New("project name is required")
	}
	if strings.Contains(s, "..") || strings.Contains(s, "//") || strings.HasPrefix(s, "__") || strings.EqualFold(s, "brain") || memengine.IsSystemShard(s) {
		return "", errors.New("invalid project name")
	}
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == '/'
		if !ok {
			return "", errors.New("project name may only contain letters, digits, '-', '_', '.', and '/'")
		}
	}
	return s, nil
}

func (s *Server) handleCreateSpace(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	name, err := normalizeCreatedSpaceName(body.Name)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.App.Index.SetSpaceState(r.Context(), name, "active"); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "space": name, "state": "active"})
}

func (s *Server) handleListSpaceNotes(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	branch := strings.TrimSpace(r.URL.Query().Get("branch"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 50
	}
	clientID, isOwnerUI := uisurface.ResolveHTTPMemoryCaller(r.Header.Get("X-Nektar-Client"), "", s.hasVerifiedOwnerOriginOrSession(r))
	items, err := s.App.Recall(r.Context(), service.RecallOptions{
		ClientID:             clientID,
		Space:                space,
		Query:                q,
		Branch:               branch,
		Limit:                limit,
		AllowUnanchoredDraft: isOwnerUI,
		IncludeLocked:        false, // Never expose Vault Access Level items via /v1/spaces/{space}/notes
		OwnerView:            isOwnerUI,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	var pausedList []int64
	if s.App.Index != nil {
		for seq := range s.App.Index.ListPausedSeqs(r.Context(), space) {
			pausedList = append(pausedList, seq)
		}
	}
	resp := map[string]any{"space": space, "notes": items, "pausedSeqs": pausedList}
	if q == "" {
		resp["stats"] = s.App.SpaceNotesStats(r.Context(), space, items)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleHygieneSummary(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	rep, err := s.App.HygieneSummary(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"summary": rep,
	})
}

func (s *Server) handleVaultAuditList(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	space := strings.TrimSpace(r.URL.Query().Get("space"))
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	if s.App == nil || s.App.Index == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "count": 0, "entries": []any{}})
		return
	}
	entries, err := s.App.Index.ListVaultAudit(r.Context(), space, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"count":   len(entries),
		"entries": entries,
	})
}

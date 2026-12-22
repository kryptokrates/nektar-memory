package server

import (
	"net/http"
	"strconv"
	"strings"
)

func (s *Server) registerSyncAndHygieneRoutes() {
	s.mux.HandleFunc("GET /v1/sync/spaces", s.handleSyncListSpaces)
	s.mux.HandleFunc("POST /v1/sync/export", s.handleSyncExportSpace)
	s.mux.HandleFunc("POST /v1/sync/import", s.handleSyncImportSpace)
	s.mux.HandleFunc("GET /v1/hygiene/summary", s.handleHygieneSummary)
	s.mux.HandleFunc("GET /v1/vault/audit", s.handleVaultAuditList)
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

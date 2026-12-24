package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/fraglaw"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func (s *Server) registerRuledOutRoutes() {
	s.mux.HandleFunc("GET /v1/spaces/{space}/ruled-out", s.handleListRuledOut)
	s.mux.HandleFunc("POST /v1/spaces/{space}/ruled-out", s.handleSaveRuledOut)
	s.mux.HandleFunc("GET /v1/spaces/{space}/ruled-out/candidates", s.handleListRuledOutCandidates)
	s.mux.HandleFunc("POST /v1/spaces/{space}/ruled-out/from-session", s.handlePromoteSessionDeadEnd)
}

func (s *Server) handleListRuledOut(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	sp := firstNonEmptyMCP(r.PathValue("space"), memengine.PersonalSpace)
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	cards, err := s.App.ListRuledOut(r.Context(), sp, q.Get("q"), q.Get("cwd"), limit)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if cards == nil {
		cards = []service.RuledOutCard{}
	}
	hookLines := fraglaw.FormatRuledOutPreHookLines(cards, fraglaw.MaxRuledOutPreHookBytes)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"space":     sp,
		"count":     len(cards),
		"cards":     cards,
		"hookLines": hookLines,
	})
}

func (s *Server) handleSaveRuledOut(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	sp := firstNonEmptyMCP(r.PathValue("space"), memengine.PersonalSpace)
	var req struct {
		service.RuledOutInput
		ClientID string `json:"clientId,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if strings.TrimSpace(req.Space) == "" {
		req.Space = sp
	}
	actor := firstNonEmptyMCP(req.ClientID, "owner")
	res, err := s.App.SaveRuledOut(r.Context(), actor, req.RuledOutInput)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, service.ErrBrainProvenanceRejected) {
			code = http.StatusForbidden
		}
		writeErr(w, code, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListRuledOutCandidates(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	sp := firstNonEmptyMCP(r.PathValue("space"), memengine.PersonalSpace)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := s.App.ListRuledOutCandidates(r.Context(), sp, limit)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if items == nil {
		items = []service.RuledOutCandidate{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "space": sp, "count": len(items), "candidates": items})
}

func (s *Server) handlePromoteSessionDeadEnd(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	sp := firstNonEmptyMCP(r.PathValue("space"), memengine.PersonalSpace)
	var req struct {
		SessionID   string `json:"sessionId"`
		Reason      string `json:"reason"`
		UseInstead  string `json:"useInstead,omitempty"`
		AllProjects bool   `json:"allProjects,omitempty"`
		EnforceGate bool   `json:"enforceGate,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.App.PromoteSessionDeadEnd(r.Context(), "owner", service.PromoteDeadEndInput{
		Space: sp, SessionID: req.SessionID, Reason: req.Reason,
		UseInstead: req.UseInstead, AllProjects: req.AllProjects, EnforceGate: req.EnforceGate,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

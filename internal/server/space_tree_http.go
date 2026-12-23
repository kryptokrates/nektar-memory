package server

import (
	"net/http"
	"strconv"
	"strings"
)

func (s *Server) registerSpaceTreeRoutes() {
	s.mux.HandleFunc("GET /v1/spaces/{space}/tree", s.handleSpaceTree)
	s.mux.HandleFunc("GET /v1/spaces/{space}/file", s.handleSpaceFile)
	s.mux.HandleFunc("POST /v1/spaces/{space}/sync-public", s.handleSpaceSyncPublic)
}

// handleSpaceSyncPublic pushes ONLY Public-zone (level 0) files of a Space to its Rules Law Book shard.
func (s *Server) handleSpaceSyncPublic(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	space := strings.TrimSpace(r.PathValue("space"))
	res, err := s.App.SyncPublicSpaceToJudge(r.Context(), space)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleSpaceTree returns the GitHub-style file tree + recent "who edited what" history of a Space.
func (s *Server) handleSpaceTree(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	space := strings.TrimSpace(r.PathValue("space"))
	branch := strings.TrimSpace(r.URL.Query().Get("branch"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	view, err := s.App.SpaceTree(r.Context(), space, branch, limit)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// handleSpaceFile reads one file at the Space branch head. Locked Vault files require explicit
// `locked=1` (owner reveal) and are audited; they are never returned otherwise.
func (s *Server) handleSpaceFile(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	space := strings.TrimSpace(r.PathValue("space"))
	q := r.URL.Query()
	branch := strings.TrimSpace(q.Get("branch"))
	relPath := strings.TrimSpace(q.Get("path"))
	if q.Get("locked") == "1" {
		view, err := s.App.ReadLockedSpaceFile(r.Context(), space, branch, relPath)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, view)
		return
	}
	view, err := s.App.ReadSpaceFile(r.Context(), space, branch, strings.TrimSpace(q.Get("atCommit")), relPath, false)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

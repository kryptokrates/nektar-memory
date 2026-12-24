package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/kryptokrates/nektar-memory/internal/service"
)

func (s *Server) handleIssueSpaceKeyRing(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	var in service.ScopedBrainKeyRingInput
	if r.Body != nil && r.Body != http.NoBody {
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	if strings.TrimSpace(in.Space) == "" {
		in.Space = space
	}
	kr, err := s.App.IssueScopedBrainKeyRing(r.Context(), in)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "space": in.Space, "keyRing": kr})
}

func (s *Server) handleRotateSpaceEpoch(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	ep, err := s.App.RotateSpaceEpoch(space)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "space": space, "newEpoch": ep})
}

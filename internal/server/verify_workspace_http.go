package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

func decodeVerifyWorkspaceParams(r *http.Request) (cwd, space string) {
	cwd = strings.TrimSpace(r.URL.Query().Get("cwd"))
	space = strings.TrimSpace(r.URL.Query().Get("space"))
	if r.Method != http.MethodPost || r.ContentLength == 0 {
		return cwd, space
	}
	var body struct {
		CWD   string `json:"cwd"`
		Space string `json:"space"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body) != nil {
		return cwd, space
	}
	if strings.TrimSpace(body.CWD) != "" {
		cwd = strings.TrimSpace(body.CWD)
	}
	if strings.TrimSpace(body.Space) != "" {
		space = strings.TrimSpace(body.Space)
	}
	return cwd, space
}

func (s *Server) handleVerifyWorkspace(w http.ResponseWriter, r *http.Request) {
	cwd, space := decodeVerifyWorkspaceParams(r)
	rep, err := s.App.VerifyWorkspaceMemory(r.Context(), cwd, space)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

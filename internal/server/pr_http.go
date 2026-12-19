package server

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/kryptokrates/nektar-memory/internal/service"
)

func (s *Server) handlePRProof(w http.ResponseWriter, r *http.Request) {
	var req service.ShareRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil && err != io.EOF {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.App.BuildGitHubPRProofBlock(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePRVerify(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Markdown string `json:"markdown"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.App.VerifyGitHubPRProofMarkdown(r.Context(), in.Markdown)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/kryptokrates/nektar-memory/internal/ilang"
)

func ilangManifestSummary() (map[string]any, error) {
	m, err := ilang.VerifyCanonIntegrity()
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"schema": m.Schema, "license": m.License, "specCommit": m.SpecCommit,
		"dictCommit": m.DictCommit, "runtimeSha256": m.Files["ilang-latest.md"].SHA256, "offline": true,
	}, nil
}

func (s *Server) writeILangDoc(w http.ResponseWriter, v any, err error) {
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleILangManifest(w http.ResponseWriter, _ *http.Request) {
	m, err := ilang.VerifyCanonIntegrity()
	s.writeILangDoc(w, m, err)
}

func (s *Server) handleILangRuntime(w http.ResponseWriter, _ *http.Request) {
	doc, err := ilang.Runtime()
	s.writeILangDoc(w, doc, err)
}

func (s *Server) handleILangFull(w http.ResponseWriter, r *http.Request) {
	doc, err := ilang.FullSection(r.URL.Query().Get("q"))
	s.writeILangDoc(w, doc, err)
}

func (s *Server) handleILangLookup(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	hits, err := ilang.LookupTerm(r.URL.Query().Get("q"), limit)
	s.writeILangDoc(w, map[string]any{"count": len(hits), "entries": hits}, err)
}

func (s *Server) handleILangSoul(w http.ResponseWriter, _ *http.Request) {
	doc, err := ilang.Soul()
	s.writeILangDoc(w, doc, err)
}

func (s *Server) handleILangSourceBook(w http.ResponseWriter, _ *http.Request) {
	doc, err := ilang.SourceBook()
	s.writeILangDoc(w, doc, err)
}

func decodeILangJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes)).Decode(dst); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return false
	}
	return true
}

func (s *Server) handleILangValidate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Text   string `json:"text"`
		Strict bool   `json:"strict"`
	}
	if !decodeILangJSON(w, r, 2<<20, &body) {
		return
	}
	res, err := ilang.Validate(body.Text, body.Strict)
	s.writeILangDoc(w, res, err)
}

func (s *Server) handleILangFV5(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Vector map[string]float64 `json:"vector"`
	}
	if decodeILangJSON(w, r, 1<<20, &body) {
		writeJSON(w, http.StatusOK, ilang.EvalFV5Traced(body.Vector))
	}
}

func (s *Server) handleBrainBoot(w http.ResponseWriter, r *http.Request) {
	maxBytes, _ := strconv.Atoi(r.URL.Query().Get("maxBytes"))
	pkt, err := s.App.BuildSessionBootPacket(r.Context(), r.URL.Query().Get("space"), maxBytes)
	s.writeILangDoc(w, pkt, err)
}

func (s *Server) handleBrainHandoffReview(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Space, Branch, Candidate         string
		Overlay, AcceptForOwner, AutoAnchor bool
	}
	if !decodeILangJSON(w, r, 2<<20, &body) {
		return
	}
	res, err := s.App.ReviewAndCommitHandoffExt(r.Context(), "http", body.Space, body.Branch, body.Candidate, body.Overlay, body.AcceptForOwner, body.AutoAnchor)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBrainSignHandoff(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Space, Branch, Markdown, Scope string
		TTLHours                       int  `json:"ttlHours"`
		AutoAnchor                     bool `json:"autoAnchor"`
	}
	if !decodeILangJSON(w, r, 2<<20, &body) {
		return
	}
	res, err := s.App.SignAndCommitHandoff(r.Context(), body.Space, body.Branch, body.Markdown, body.Scope, time.Duration(max(body.TTLHours, 0))*time.Hour, body.AutoAnchor)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBrainHandoffClose(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Space, Branch, Slug string
		NextTask            string `json:"nextTask"`
	}
	if !decodeILangJSON(w, r, 256<<10, &body) {
		return
	}
	res, err := s.App.CloseAndArchiveHandoff(r.Context(), body.Space, body.Branch, body.Slug, body.NextTask)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBrainPaste(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	pkt, err := s.App.BuildBrainPastePacket(r.Context(), q.Get("space"), q.Get("branch"), "", q.Get("lang"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, pkt)
}

func (s *Server) handleBrainConfirmExclude(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Space, Branch, Path string
		ExcludeID           string `json:"excludeId"`
		AutoAnchor          bool   `json:"autoAnchor"`
	}
	if !decodeILangJSON(w, r, 256<<10, &body) {
		return
	}
	res, err := s.App.ConfirmBrainExclude(r.Context(), body.Space, body.Branch, body.Path, "", body.ExcludeID, body.AutoAnchor)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

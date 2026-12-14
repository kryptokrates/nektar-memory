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
		"schema":        m.Schema,
		"license":       m.License,
		"specCommit":    m.SpecCommit,
		"dictCommit":    m.DictCommit,
		"runtimeSha256": m.Files["ilang-latest.md"].SHA256,
		"offline":       true,
	}, nil
}

func (s *Server) handleILangManifest(w http.ResponseWriter, _ *http.Request) {
	m, err := ilang.VerifyCanonIntegrity()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, m)
}

func (s *Server) handleILangRuntime(w http.ResponseWriter, _ *http.Request) {
	doc, err := ilang.Runtime()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, doc)
}

func (s *Server) handleILangFull(w http.ResponseWriter, r *http.Request) {
	doc, err := ilang.FullSection(r.URL.Query().Get("q"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, doc)
}

func (s *Server) handleILangLookup(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	hits, err := ilang.LookupTerm(r.URL.Query().Get("q"), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"count": len(hits), "entries": hits})
}

func (s *Server) handleILangSoul(w http.ResponseWriter, _ *http.Request) {
	doc, err := ilang.Soul()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, doc)
}

func (s *Server) handleILangSourceBook(w http.ResponseWriter, _ *http.Request) {
	doc, err := ilang.SourceBook()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, doc)
}

func (s *Server) handleILangValidate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Text   string `json:"text"`
		Strict bool   `json:"strict"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := ilang.Validate(body.Text, body.Strict)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleILangFV5(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Vector map[string]float64 `json:"vector"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, ilang.EvalFV5Traced(body.Vector))
}

func (s *Server) handleBrainBoot(w http.ResponseWriter, r *http.Request) {
	maxBytes, _ := strconv.Atoi(r.URL.Query().Get("maxBytes"))
	pkt, err := s.App.BuildSessionBootPacket(r.Context(), r.URL.Query().Get("space"), maxBytes)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, pkt)
}

func (s *Server) handleBrainHandoffReview(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Space          string `json:"space"`
		Branch         string `json:"branch"`
		Candidate      string `json:"candidate"`
		Overlay        bool   `json:"overlay"`
		AcceptForOwner bool   `json:"acceptForOwner"`
		AutoAnchor     bool   `json:"autoAnchor"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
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
		Space      string `json:"space"`
		Branch     string `json:"branch"`
		Markdown   string `json:"markdown"`
		Scope      string `json:"scope"`
		TTLHours   int    `json:"ttlHours"`
		AutoAnchor bool   `json:"autoAnchor"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	var ttl time.Duration
	if body.TTLHours > 0 {
		ttl = time.Duration(body.TTLHours) * time.Hour
	}
	res, err := s.App.SignAndCommitHandoff(r.Context(), body.Space, body.Branch, body.Markdown, body.Scope, ttl, body.AutoAnchor)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBrainHandoffClose(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Space    string `json:"space"`
		Branch   string `json:"branch"`
		Slug     string `json:"slug"`
		NextTask string `json:"nextTask"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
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
	pkt, err := s.App.BuildBrainPastePacket(
		r.Context(),
		r.URL.Query().Get("space"),
		r.URL.Query().Get("branch"),
		"",
		r.URL.Query().Get("lang"),
	)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, pkt)
}

func (s *Server) handleBrainConfirmExclude(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Space      string `json:"space"`
		Branch     string `json:"branch"`
		Path       string `json:"path"`
		ExcludeID  string `json:"excludeId"`
		AutoAnchor bool   `json:"autoAnchor"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.App.ConfirmBrainExclude(r.Context(), body.Space, body.Branch, body.Path, "", body.ExcludeID, body.AutoAnchor)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

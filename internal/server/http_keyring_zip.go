package server

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func encodeBase64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

func decodeBase64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.TrimSpace(s))
}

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

func (s *Server) handleExportScopedBrainZip(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	var req struct {
		KeyRing *lattice.KeyRing `json:"keyRing,omitempty"`
	}
	if r.Body != nil && r.Body != http.NoBody {
		if err := json.NewDecoder(io.LimitReader(r.Body, 512<<10)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	zipBytes, man, err := s.App.ExportScopedBrainZip(r.Context(), space, req.KeyRing)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"manifest":  man,
		"zipBase64": base64.StdEncoding.EncodeToString(zipBytes),
	})
}

func (s *Server) handleVerifyScopedBrainZip(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ZipBase64          string `json:"zipBase64"`
		ExpectedIssuerPub  string `json:"expectedIssuerPubHex,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 36<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.ZipBase64))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	rep, err := service.VerifyScopedBrainZip(raw, req.ExpectedIssuerPub)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleImportScopedBrainZip(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	var req struct {
		ZipBase64         string `json:"zipBase64"`
		ExpectedIssuerPub string `json:"expectedIssuerPubHex,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 36<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.ZipBase64))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.App.ImportScopedBrainZip(r.Context(), raw, space, req.ExpectedIssuerPub)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

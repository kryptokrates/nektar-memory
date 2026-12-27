package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
)

func (s *Server) handleSyncListSpaces(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	spaces, err := s.App.ListSyncableSpaces(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "spaces": spaces})
}

func (s *Server) handleSyncExportSpace(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Space              string `json:"space"`
		SinceCommit        string `json:"sinceCommit,omitempty"`
		IncludeLockedVault bool   `json:"includeLockedVault,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	payload, err := s.App.ExportSpaceSyncPacket(r.Context(), req.Space, req.SinceCommit, req.IncludeLockedVault)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "payload": payload})
}

func (s *Server) handleSyncImportSpace(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Space              string            `json:"space"`
		PacketB64          string            `json:"packetB64"`
		LegacyCapsuleB64   string            `json:"capsuleB64,omitempty"`
		DomainsByHDP       map[string]string `json:"domainsByHdp,omitempty"`
		IncludeLockedVault bool              `json:"includeLockedVault,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 48<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	b64 := strings.TrimSpace(req.PacketB64)
	if b64 == "" {
		b64 = strings.TrimSpace(req.LegacyCapsuleB64)
	}
	rawCap, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(rawCap) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "valid base64 sync capsule required"})
		return
	}
	res, err := s.App.ImportSpaceSyncPacket(r.Context(), req.Space, rawCap, req.DomainsByHDP, req.IncludeLockedVault)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	headCommit := ""
	if br, bErr := s.App.DB.GetMemBranch(strings.TrimSpace(req.Space), "main"); bErr == nil {
		headCommit = br.HeadCommit
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"result":     res,
		"headCommit": headCommit,
	})
}

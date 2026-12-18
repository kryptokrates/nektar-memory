package server

import (
	"encoding/json"
	"net/http"
)

func (s *Server) handleListVaults(w http.ResponseWriter, _ *http.Request) {
	vaults := s.App.ListAttachedVaults()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"count":  len(vaults),
		"vaults": vaults,
	})
}

func (s *Server) handleAttachVault(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path  string `json:"path"`
		Space string `json:"space,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	res, err := s.App.AttachVault(r.Context(), body.Path, body.Space)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"result": res,
	})
}

func (s *Server) handleDetachVault(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Target string `json:"target"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	removed, err := s.App.DetachVault(body.Target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"removed": removed,
	})
}

func (s *Server) handleRefreshVaultRules(w http.ResponseWriter, r *http.Request) {
	updated, err := s.App.RefreshVaultRuleMirrors(r.Context())
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"updated": updated,
			"warning": err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"updated": updated,
	})
}

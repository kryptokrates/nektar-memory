package server

import (
	"encoding/json"
	"net/http"
	"strings"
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

func (s *Server) handleVaultItemsList(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var body struct {
		Space string `json:"space,omitempty"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body)
	}
	items, err := s.App.ListLockedItems(r.Context(), body.Space)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"count": len(items),
		"items": items,
	})
}

type vaultItemRefReq struct {
	Space string `json:"space"`
	Seq   int64  `json:"seq"`
}

func decodeVaultItemRef(w http.ResponseWriter, r *http.Request) (vaultItemRefReq, bool) {
	w.Header().Set("Cache-Control", "no-store")
	var body vaultItemRefReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return body, false
	}
	return body, true
}

func (s *Server) handleVaultItemsRead(w http.ResponseWriter, r *http.Request) {
	body, ok := decodeVaultItemRef(w, r)
	if !ok {
		return
	}
	item, err := s.App.ReadLockedItem(r.Context(), body.Space, body.Seq)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"item": item,
	})
}

func (s *Server) handleVaultItemsSave(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var body struct {
		Space string `json:"space"`
		Seq   int64  `json:"seq"`
		Text  string `json:"text"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*1024*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	item, err := s.App.UpdateLockedItem(r.Context(), body.Space, body.Seq, body.Text)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"item": item,
	})
}

func (s *Server) handleVaultItemsUnlock(w http.ResponseWriter, r *http.Request) {
	body, ok := decodeVaultItemRef(w, r)
	if !ok {
		return
	}
	res, err := s.App.UnlockItemToDisk(r.Context(), body.Space, body.Seq)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"result": res,
	})
}

func (s *Server) handleSpaceProofOverlay(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	space := strings.TrimSpace(r.PathValue("space"))
	var body struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	ov, err := s.App.ComputeNoteProofOverlay(r.Context(), space, body.Path, body.Content)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"overlay": ov,
	})
}

func (s *Server) handleJudgeRules(w http.ResponseWriter, r *http.Request) {
	if s.App == nil || s.App.Judge == nil || !s.App.Judge.Configured() {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"configured": false,
			"rulebooks":  []any{},
		})
		return
	}
	schemas, err := s.App.Judge.ListRulebookSchemas(r.Context(), 25)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"configured": true,
			"warning":    err.Error(),
			"rulebooks":  []any{},
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"configured": true,
		"count":      len(schemas),
		"rulebooks":  schemas,
	})
}

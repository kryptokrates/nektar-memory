package server

import (
	"net/http"

	"github.com/kryptokrates/nektar-memory/internal/hooks"
)

func (s *Server) handleHookEvent(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.App == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "memory app unavailable"})
		return
	}
	b := hooks.NewInProcessBackendWithIndex(s.App.Engine, s.App.Index, s.App.Grace)
	b.RememberNote = s.App.Remember
	hooks.ServeEventHTTP(w, r, b)
	s.publishClientActivity("dock", "client_activity", r.URL.Query().Get("provider"), nil)
}

package server

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/kryptokrates/nektar-core/bstack"

	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/ilang"
)

func (s *Server) doorsManager() *doors.Manager {
	return doors.NewManager(s.App.DB, s.App.Port, bstack.NewGroupRegistry())
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if s.App == nil || s.App.DB == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"ok":     false,
			"status": "unavailable",
			"reason": "store_unavailable",
		})
		return
	}
	cm, err := ilang.VerifyCanonIntegrity()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"ok":     false,
			"status": "degraded",
			"reason": "ilang_canon_integrity_failed",
			"error":  err.Error(),
		})
		return
	}
	judgeHealth := s.App.Judge.Health(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"status":         "ready",
		"app":            "nektar-memory",
		"version":        s.Version,
		"network":        s.App.Network,
		"headless":       true,
		"consoleUrl":     s.consoleRedirectURL(),
		"authEnforced":   s.AuthToken != "",
		"ilangOffline":   true,
		"ilangCanonSha":  cm.Files["ilang-latest.md"].SHA256,
		"judgeConnected": judgeHealth.Connected,
	})
}

func (s *Server) handleDoorsStatus(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	if space == "" {
		space = "brain"
	}
	st := s.doorsManager().Status(space)
	logs := doors.GetOwnerLogStreamSummary(s.App.DB, space)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"hall":  st,
		"blogs": logs,
	})
}

func (s *Server) handleDoorsImport(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	if space == "" {
		space = "brain"
	}
	var in struct {
		LedgerEnv string `json:"ledgerEnv"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	rep, err := s.doorsManager().ImportLedgerEnv(r.Context(), space, []byte(in.LedgerEnv))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "report": rep})
}

func (s *Server) handleDoorsEnroll(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	if space == "" {
		space = "brain"
	}
	var in struct {
		PubHex string `json:"pubHex"`
		Label  string `json:"label"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	st, err := s.doorsManager().EnrollDevice(space, in.PubHex, in.Label)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "hall": st})
}

func (s *Server) handleDoorsRevoke(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	if space == "" {
		space = "brain"
	}
	var in struct {
		PubHex string `json:"pubHex"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	st, err := s.doorsManager().RevokeDevice(space, in.PubHex)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "hall": st})
}

func (s *Server) handleLogsSummary(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	if space == "" {
		space = "brain"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"space": space,
		"blogs": doors.GetOwnerLogStreamSummary(s.App.DB, space),
	})
}

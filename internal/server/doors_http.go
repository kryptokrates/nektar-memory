package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"

	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/ilang"
	"github.com/kryptokrates/nektar-memory/internal/service"
	"github.com/kryptokrates/nektar-memory/internal/uisurface"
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
	s.publishEvent("doors", "imported", map[string]any{"space": space})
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
	s.publishEvent("doors", "enrolled", map[string]any{"space": space})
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
	s.publishEvent("doors", "revoked", map[string]any{"space": space})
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

func (s *Server) handleDoorsAdd(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	if space == "" {
		space = "brain"
	}
	var in struct {
		Name        string   `json:"name"`
		Value       string   `json:"value"`
		Door        string   `json:"door"`
		Kind        string   `json:"kind"`
		Scope       []string `json:"scope"`
		Top         bool     `json:"top"`
		GrantMode   string   `json:"grantMode"`
		VerifyCmd   string   `json:"verifyCmd"`
		RecoverHint string   `json:"recoverHint"`
		Why         string   `json:"why"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	valBytes := []byte(in.Value)
	de, err := s.doorsManager().AddDoor(r.Context(), doors.AddDoorInput{
		Vault:       space,
		Name:        in.Name,
		Value:       valBytes,
		Door:        in.Door,
		Kind:        in.Kind,
		Scope:       in.Scope,
		Top:         in.Top,
		GrantMode:   in.GrantMode,
		VerifyCmd:   in.VerifyCmd,
		RecoverHint: in.RecoverHint,
		Why:         in.Why,
	})
	core.ZeroBytes(valBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	s.publishEvent("doors", "added", map[string]any{"space": space, "name": in.Name})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "door": de})
}

func (s *Server) handleDoorsUnlock(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	if space == "" {
		space = "brain"
	}
	var in struct {
		DoorName           string   `json:"doorName"`
		Branch             string   `json:"branch"`
		CallerPubHex       string   `json:"callerPubHex"`
		CallerChallengeTs  int64    `json:"callerChallengeTs"`
		CallerChallengeSig string   `json:"callerChallengeSig"`
		RequestedScope     []string `json:"requestedScope"`
		ApprovalTicket     string   `json:"approvalTicket"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	caller := strings.TrimSpace(r.Header.Get("X-Nektar-Client"))
	clientLabel := "http"
	if caller != "" && !uisurface.IsTrustedOwnerUIClient(caller) {
		clientLabel = caller
	}
	res, err := s.App.UnlockDoorGoverned(r.Context(), service.GovernedDoorUnlockRequest{
		Space:              space,
		Branch:             in.Branch,
		Vault:              space,
		DoorName:           in.DoorName,
		CallerPubHex:       in.CallerPubHex,
		CallerChallengeTs:  in.CallerChallengeTs,
		CallerChallengeSig: in.CallerChallengeSig,
		RequireCallerAuth:  true,
		RequestedScope:     in.RequestedScope,
		ApprovalTicket:     in.ApprovalTicket,
		ClientID:           clientLabel,
	})
	if errors.Is(err, service.ErrDoorEscalatedPending) && res != nil {
		writeJSON(w, http.StatusAccepted, res)
		return
	}
	if err != nil {
		if res != nil {
			writeJSON(w, http.StatusForbidden, res)
			return
		}
		writeErr(w, http.StatusForbidden, err)
		return
	}
	s.publishEvent("doors", "unseal", map[string]any{"space": space, "client": clientLabel, "name": in.DoorName})
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDoorsHarvest(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	if space == "" {
		space = "brain"
	}
	var in struct {
		Branch string `json:"branch"`
		DryRun bool   `json:"dryRun"`
	}
	if r.ContentLength > 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&in); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	rep, err := s.App.HarvestSpaceSecrets(r.Context(), space, in.Branch, in.DryRun)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if !in.DryRun {
		s.publishEvent("doors", "harvested", map[string]any{"space": space})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "report": rep})
}

package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/memengine"

	"github.com/kryptokrates/nektar-memory/internal/extract"
	"github.com/kryptokrates/nektar-memory/internal/hooks"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func (s *Server) handleHookAppendTrace(w http.ResponseWriter, r *http.Request) {
	var in memengine.AppendTraceInput
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	backend := hooks.NewInProcessBackendWithIndex(s.App.Engine, s.App.Index, s.App.Grace)
	res, err := backend.AppendTrace(r.Context(), in)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if res == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleHookAutoCapture(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ClientID           string                       `json:"clientId"`
		SessionID          string                       `json:"sessionId"`
		Directives         []extract.ExtractedDirective `json:"directives"`
		DerivedFromTraceID string                       `json:"derivedFromTraceId"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	backend := hooks.NewInProcessBackendWithIndex(s.App.Engine, s.App.Index, s.App.Grace)
	backend.RememberNote = s.App.Remember
	saved, err := backend.SaveDirectives(r.Context(), in.ClientID, in.SessionID, in.Directives, in.DerivedFromTraceID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "saved": saved})
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.URL.Query().Get("space"))
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 30
	}
	items, err := s.App.Index.SearchSessions(r.Context(), q, space, limit)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if items == nil {
		items = []memindex.SessionCapsule{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"space":    space,
		"count":    len(items),
		"sessions": items,
	})
}

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	cap, err := s.App.Index.GetSessionCapsule(r.Context(), id)
	if err != nil {
		if errors.Is(err, memindex.ErrSessionNotFound) {
			writeErr(w, http.StatusNotFound, err)
			return
		}
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "session": cap})
}

func (s *Server) handleCaptureSession(w http.ResponseWriter, r *http.Request) {
	var cap memindex.SessionCapsule
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&cap); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.App.CaptureSession(r.Context(), cap); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sessionId": cap.SessionID})
}

func (s *Server) handlePromoteSession(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		Space string `json:"space"`
		Path  string `json:"path"`
	}
	if r.ContentLength != 0 {
		_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body)
	}
	res, err := s.App.PromoteSessionToNote(r.Context(), "http", id, body.Space, body.Path)
	if err != nil {
		if errors.Is(err, memindex.ErrSessionNotFound) {
			writeErr(w, http.StatusNotFound, err)
			return
		}
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAutoPromoteSession(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		ClientID string `json:"clientId"`
	}
	if r.ContentLength != 0 {
		_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body)
	}
	cid := strings.TrimSpace(body.ClientID)
	if cid == "" {
		cid = "hook"
	}
	res, promoted, err := s.App.AutoPromoteWorkIfEligible(r.Context(), cid, id)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if !promoted || res == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "promoted": false, "sessionId": id})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"promoted":      true,
		"sessionId":     res.SessionID,
		"space":         res.Space,
		"path":          res.Path,
		"seq":           res.Seq,
		"title":         res.Title,
		"reason":        res.Reason,
		"savedStepsEst": res.SavedStepsEst,
		"receiptToken":  res.ReceiptToken,
	})
}

func (s *Server) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.App.Index.DeleteSessionCapsule(r.Context(), id); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sessionId": id})
}

func (s *Server) handleSpaceGraph(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	branch := strings.TrimSpace(r.URL.Query().Get("branch"))
	graph, err := s.App.SpaceGraph(r.Context(), space, branch)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, graph)
}

func (s *Server) handleNoteConnections(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.PathValue("space"))
	seq, _ := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("seq")), 10, 64)
	relPath := strings.TrimSpace(r.URL.Query().Get("path"))
	conn, err := s.App.NoteConnections(r.Context(), space, seq, relPath)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, conn)
}

func (s *Server) handleBrainConsolidate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Space     string  `json:"space"`
		Branch    string  `json:"branch"`
		Dir       string  `json:"dir"`
		Threshold float64 `json:"threshold"`
	}
	if r.ContentLength != 0 {
		if err := json.NewDecoder(io.LimitReader(r.Body, 128<<10)).Decode(&in); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	if strings.TrimSpace(in.Dir) != "" {
		rep, err := s.App.ConsolidateDir(in.Dir, in.Space, in.Threshold)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, rep)
		return
	}
	rep, err := s.App.ConsolidateSpace(r.Context(), in.Space, in.Branch, in.Threshold)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleShare(w http.ResponseWriter, r *http.Request) {
	var req service.ShareRequest
	if r.ContentLength != 0 {
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	res, err := s.App.Share(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSharePreview(w http.ResponseWriter, r *http.Request) {
	var req service.ShareRequest
	if r.ContentLength != 0 {
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	req.DryRun = true
	res, err := s.App.Share(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAdoptMemoryPacket(w http.ResponseWriter, r *http.Request) {
	var req service.AdoptRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.App.AdoptMemoryPacket(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	s.publishEvent("spaces", "adopted", nil)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListGraceUndo(w http.ResponseWriter, _ *http.Request) {
	items := s.App.ListPendingUndo()
	if items == nil {
		items = []service.PendingUndoItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"count": len(items),
		"items": items,
	})
}

func (s *Server) handleGraceUndo(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CaptureID string `json:"captureId"`
	}
	if r.ContentLength != 0 {
		_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body)
	}
	res, err := s.App.UndoPendingCapture(r.Context(), body.CaptureID)
	if err != nil {
		if errors.Is(err, service.ErrNoPendingUndo) {
			writeErr(w, http.StatusNotFound, err)
			return
		}
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	s.publishEvent("grace", "undone", map[string]any{"captureId": body.CaptureID})
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleWorkImpactStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.App.WorkImpactStats(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"stats": stats,
	})
}

func (s *Server) handleFailureMatrix(w http.ResponseWriter, r *http.Request) {
	space := strings.TrimSpace(r.URL.Query().Get("space"))
	mat, err := s.App.Index.TransitionFailureMatrix(r.Context(), space)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"matrix": mat,
	})
}

func (s *Server) handleListTraces(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	space := strings.TrimSpace(q.Get("space"))
	sessionID := strings.TrimSpace(q.Get("session"))
	noteStr := strings.TrimSpace(q.Get("note"))
	withPayload := q.Get("payload") == "1" || strings.EqualFold(q.Get("payload"), "true")
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 50
	}
	owner := memengine.OwnerPrincipal()
	var (
		traces []memengine.TraceView
		err    error
	)
	switch {
	case noteStr != "":
		noteSeq, pErr := strconv.ParseInt(noteStr, 10, 64)
		if pErr != nil || noteSeq <= 0 {
			writeErr(w, http.StatusBadRequest, errors.New("note must be a positive integer seq"))
			return
		}
		if space == "" {
			space = memengine.PersonalSpace
		}
		traces, err = s.App.Engine.InspectNoteLineage(r.Context(), space, noteSeq, withPayload, owner)
	case sessionID != "":
		traces, err = s.App.Engine.InspectSessionTraces(r.Context(), space, sessionID, withPayload, limit, owner)
	case space != "":
		traces, err = s.App.Engine.ListSpaceTraceViews(r.Context(), space, withPayload, limit, owner)
	default:
		spaces, _ := s.App.Engine.ListUserShards()
		for _, sh := range spaces {
			if tv, lErr := s.App.Engine.ListSpaceTraceViews(r.Context(), sh, withPayload, 20, owner); lErr == nil {
				traces = append(traces, tv...)
			}
		}
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if traces == nil {
		traces = []memengine.TraceView{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"space":   space,
		"session": sessionID,
		"count":   len(traces),
		"traces":  traces,
	})
}

func (s *Server) handleTraceCompact(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OlderThanSec int64  `json:"olderThanSec"`
		MaxMB        *int64 `json:"maxMb"`
	}
	if r.Body != nil && r.Body != http.NoBody {
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	var dur time.Duration
	if req.OlderThanSec > 0 {
		dur = time.Duration(req.OlderThanSec) * time.Second
	}
	maxMB := int64(-1)
	if req.MaxMB != nil {
		maxMB = *req.MaxMB
	}
	deleted, freed, err := s.App.Engine.CompactTraces(dur, maxMB)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"deletedRows": deleted,
		"freedBytes":  freed,
	})
}

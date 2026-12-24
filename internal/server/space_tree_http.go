package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/doors"
)

func (s *Server) registerSpaceTreeRoutes() {
	s.mux.HandleFunc("GET /v1/spaces/{space}/tree", s.handleSpaceTree)
	s.mux.HandleFunc("GET /v1/spaces/{space}/file", s.handleSpaceFile)
	s.mux.HandleFunc("POST /v1/spaces/{space}/sync-public", s.handleSpaceSyncPublic)
	s.mux.HandleFunc("POST /v1/spaces/{space}/promote-public", s.handleSpacePromotePublic)
	s.mux.HandleFunc("POST /v1/spaces/{space}/public-recall", s.handleSpacePublicRecall)
	s.mux.HandleFunc("POST /v1/spaces/{space}/fragments/{seq}/pause", s.handlePauseSpaceNote)
	s.mux.HandleFunc("POST /v1/spaces/{space}/notes/{seq}/pause", s.handlePauseSpaceNote)
}

// handleSpaceSyncPublic pushes ONLY Public-zone (level 0) files of a Space to its Rules Law Book shard.
func (s *Server) handleSpaceSyncPublic(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	space := strings.TrimSpace(r.PathValue("space"))
	res, err := s.App.SyncPublicSpaceToJudge(r.Context(), space)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handlePauseSpaceNote pauses or resumes a specific note seq so AI agents skip it during recall without deleting it.
func (s *Server) handlePauseSpaceNote(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.App == nil || s.App.Index == nil {
		writeErr(w, http.StatusServiceUnavailable, errors.New("index unavailable"))
		return
	}
	space := strings.TrimSpace(r.PathValue("space"))
	seq, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("seq")), 10, 64)
	if space == "" || err != nil || seq <= 0 {
		writeErr(w, http.StatusBadRequest, errors.New("valid space and note seq are required"))
		return
	}
	var req struct {
		Paused *bool `json:"paused,omitempty"`
	}
	if r.ContentLength != 0 {
		if dErr := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); dErr != nil && !errors.Is(dErr, io.EOF) {
			writeErr(w, http.StatusBadRequest, dErr)
			return
		}
	}
	target := !s.App.Index.IsNotePaused(r.Context(), space, seq)
	if req.Paused != nil {
		target = *req.Paused
	}
	if err := s.App.Index.SetNotePaused(r.Context(), space, seq, target); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if s.App.Engine != nil {
		_, _, _ = s.App.Engine.CommitSystemAuditRecord(r.Context(), memengine.PoliciesShard, "fragment-pause", map[string]any{
			"kind": "fragment-pause", "space": space, "seq": seq, "paused": target,
		}, false)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"space":  space,
		"seq":    seq,
		"paused": target,
	})
}

// handleSpacePromotePublic promotes an explicit owner-checked list of Working Memory files in a Space
// to Public (level 0) after running secret-safety checks and refusing any Locked Vault item fail-closed.
func (s *Server) handleSpacePromotePublic(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.App == nil || s.App.Engine == nil {
		writeErr(w, http.StatusServiceUnavailable, errors.New("service unavailable"))
		return
	}
	space := strings.TrimSpace(r.PathValue("space"))
	if space == "" {
		writeErr(w, http.StatusBadRequest, errors.New("space is required"))
		return
	}
	var req struct {
		Seqs       []int64  `json:"seqs,omitempty"`
		Paths      []string `json:"paths,omitempty"`
		SyncToRule bool     `json:"syncToRules"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 128<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if len(req.Seqs) == 0 && len(req.Paths) == 0 {
		writeErr(w, http.StatusBadRequest, errors.New("select at least one memory fragment (#seq) to mark Public"))
		return
	}

	clean := make([]publicPromotionCandidate, 0, len(req.Seqs)+len(req.Paths))
	seenSeq := make(map[int64]bool, len(req.Seqs))
	for _, seq := range req.Seqs {
		if seq <= 0 || seenSeq[seq] {
			continue
		}
		seenSeq[seq] = true
		rec, err := s.App.DB.GetFragment(space, seq)
		if err != nil || rec.Seq == 0 || rec.Forgotten {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("fragment %s#%d not found", space, seq))
			return
		}
		if rec.Level >= memengine.LockedNoteLevel || (rec.Path != "" && doors.IsForbiddenSecretPath(rec.Path)) {
			writeErr(w, http.StatusForbidden, fmt.Errorf("locked vault fragment %s#%d can never be promoted to Public", space, seq))
			return
		}
		plain, ok := s.App.Engine.OpenFragmentPlaintext(r.Context(), rec, memengine.OpenPlaintextOpts{Principal: memengine.OwnerPrincipal()})
		if !ok {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("cannot open fragment %s#%d", space, seq))
			return
		}
		txt := string(plain)
		low := strings.ToLower(txt)
		if strings.Contains(low, "[!lock]") || strings.Contains(low, "[!only-me]") ||
			strings.Contains(low, "nektar:redacted") || strings.Contains(low, "nektar_lock") {
			writeErr(w, http.StatusUnprocessableEntity, fmt.Errorf("fragment %s#%d contains a Locked Vault span and cannot be promoted to Public", space, seq))
			return
		}
		label := rec.Path
		if label == "" {
			label = fmt.Sprintf("fragment-%d.md", seq)
		}
		if err := doors.CheckPushSecretSafety(label, plain); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err)
			return
		}
		if rec.Level == 0 && rec.Public {
			continue
		}
		clean = append(clean, publicPromotionCandidate{path: rec.Path, text: txt, seq: rec.Seq})
	}

	if len(req.Paths) > 0 {
		lockedByPath, seqByPath := s.collectSpacePathLockAndSeqMap(r, space)
		seen := make(map[string]bool, len(req.Paths))
		for _, rawPath := range req.Paths {
			p := strings.TrimSpace(rawPath)
			if p == "" || seen[p] {
				continue
			}
			seen[p] = true
			cand, skip, code, err := s.validatePublicPromotionPath(r, space, p, lockedByPath[p], seqByPath[p])
			if err != nil {
				writeErr(w, code, err)
				return
			}
			if !skip {
				clean = append(clean, cand)
			}
		}
	}

	promoted := make([]string, 0, len(clean))
	promotedSeqs := make([]int64, 0, len(clean))
	for _, c := range clean {
		res, err := s.App.Remember(r.Context(), "owner", memengine.RememberInput{
			Shard:                   space,
			Path:                    c.path,
			Text:                    c.text,
			Public:                  true,
			Level:                   0,
			Supersedes:              c.seq,
			AllowOperatorReclassify: true,
			CommitMessage:           fmt.Sprintf("Promote fragment #%d to Public", c.seq),
		})
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("promote #%d: %w", c.seq, err))
			return
		}
		ref := c.path
		if ref == "" {
			ref = fmt.Sprintf("%s#%d", space, res.Seq)
		}
		promoted = append(promoted, ref)
		promotedSeqs = append(promotedSeqs, res.Seq)
	}

	resp := map[string]any{
		"ok":           true,
		"space":        space,
		"promoted":     promoted,
		"promotedSeqs": promotedSeqs,
		"count":        len(promoted),
	}
	if req.SyncToRule {
		if syncRes, err := s.App.SyncPublicSpaceToJudge(r.Context(), space); err == nil && syncRes != nil {
			resp["sync"] = syncRes
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

type publicPromotionCandidate struct {
	path string
	text string
	seq  int64
}

func (s *Server) collectSpacePathLockAndSeqMap(r *http.Request, space string) (map[string]bool, map[string]int64) {
	lockedByPath := make(map[string]bool)
	seqByPath := make(map[string]int64)
	if tree, err := s.App.SpaceTree(r.Context(), space, "", 20); err == nil && tree != nil {
		for _, tf := range tree.Files {
			seqByPath[tf.Path] = tf.LatestSeq
			if tf.LockedSeq > 0 || tf.LockedParts > 0 || tf.Level >= memengine.LockedNoteLevel {
				lockedByPath[tf.Path] = true
			}
		}
	}
	return lockedByPath, seqByPath
}

func (s *Server) validatePublicPromotionPath(
	r *http.Request,
	space, p string,
	isLocked bool,
	latestSeq int64,
) (publicPromotionCandidate, bool, int, error) {
	if doors.IsForbiddenSecretPath(p) || isLocked {
		return publicPromotionCandidate{}, false, http.StatusForbidden, fmt.Errorf("locked vault or secret file %q can never be promoted to Public", p)
	}
	view, err := s.App.ReadSpaceFile(r.Context(), space, "", "", p, false)
	if err != nil {
		return publicPromotionCandidate{}, false, http.StatusBadRequest, fmt.Errorf("read %q: %w", p, err)
	}
	if view.Level >= memengine.LockedNoteLevel {
		return publicPromotionCandidate{}, false, http.StatusForbidden, fmt.Errorf("locked vault item %q can never be promoted to Public", p)
	}
	low := strings.ToLower(view.Text)
	if strings.Contains(low, "[!lock]") || strings.Contains(low, "[!only-me]") ||
		strings.Contains(low, "nektar:redacted") || strings.Contains(low, "nektar_lock") {
		return publicPromotionCandidate{}, false, http.StatusUnprocessableEntity, fmt.Errorf("%q contains a Locked Vault block and cannot be promoted to Public as a whole file", p)
	}
	if err := doors.CheckPushSecretSafety(p, []byte(view.Text)); err != nil {
		return publicPromotionCandidate{}, false, http.StatusUnprocessableEntity, err
	}
	if view.Level == 0 {
		return publicPromotionCandidate{}, true, 0, nil
	}
	return publicPromotionCandidate{path: p, text: view.Text, seq: latestSeq}, false, 0, nil
}

// handleSpacePublicRecall serves deterministic Level-0 Public-zone recall ONLY (used by the
// BRC-105 Live Oracle tunnel on :18420; Working Memory and Locked Vault are strictly excluded).
func (s *Server) handleSpacePublicRecall(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.App == nil {
		writeErr(w, http.StatusServiceUnavailable, errors.New("service unavailable"))
		return
	}
	space := strings.TrimSpace(r.PathValue("space"))
	var req struct {
		Query string `json:"query"`
		Limit int    `json:"limit,omitempty"`
	}
	if r.ContentLength != 0 {
		if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	items, err := s.App.RecallPublicSpaceOnly(r.Context(), space, req.Query, req.Limit)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"space":    space,
		"zone":     "Public",
		"count":    len(items),
		"snippets": items,
	})
}

// handleSpaceTree returns the GitHub-style file tree + recent "who edited what" history of a Space.
func (s *Server) handleSpaceTree(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	space := strings.TrimSpace(r.PathValue("space"))
	branch := strings.TrimSpace(r.URL.Query().Get("branch"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	view, err := s.App.SpaceTree(r.Context(), space, branch, limit)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// handleSpaceFile reads one file at the Space branch head. Locked Vault files require explicit
// `locked=1` (owner reveal) and are audited; they are never returned otherwise.
func (s *Server) handleSpaceFile(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	space := strings.TrimSpace(r.PathValue("space"))
	q := r.URL.Query()
	branch := strings.TrimSpace(q.Get("branch"))
	relPath := strings.TrimSpace(q.Get("path"))
	if q.Get("locked") == "1" {
		view, err := s.App.ReadLockedSpaceFile(r.Context(), space, branch, relPath)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, view)
		return
	}
	view, err := s.App.ReadSpaceFile(r.Context(), space, branch, strings.TrimSpace(q.Get("atCommit")), relPath, false)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

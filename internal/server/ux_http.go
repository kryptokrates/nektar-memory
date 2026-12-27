package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/ingest"
	"github.com/kryptokrates/nektar-memory/internal/service"
	"github.com/kryptokrates/nektar-memory/internal/uisurface"
)

func (s *Server) registerUXRoutes() {
	s.mux.HandleFunc("GET /v1/spaces/{space}/fragments", s.handleSpaceFragments)
	s.mux.HandleFunc("POST /v1/spaces/{space}/view-as", s.handleSpaceViewAs)
	s.mux.HandleFunc("GET /v1/spaces/{space}/fragments/{seq}/lineage", s.handleFragmentLineage)
	s.mux.HandleFunc("GET /v1/spaces/{space}/fragments/{seq}/explore", s.handleFragmentLineage)
	s.mux.HandleFunc("POST /v1/spaces/{space}/fragments/{seq}/authority", s.handleFragmentAuthority)
	s.mux.HandleFunc("GET /v1/spaces/{space}/active-law", s.handleListActiveLaw)
	s.mux.HandleFunc("POST /v1/spaces/{space}/active-law", s.handlePromoteActiveLaw)
	s.mux.HandleFunc("GET /v1/spaces/{space}/keyrings", s.handleListIssuedKeyRings)
	s.mux.HandleFunc("POST /v1/spaces/{space}/keyrings/revoke", s.handleRevokeIssuedKeyRing)
	s.mux.HandleFunc("GET /v1/hygiene/defense-digest", s.handleDefenseDigest)
	s.mux.HandleFunc("POST /v1/hygiene/confirm", s.handleHygieneConfirm)
	s.mux.HandleFunc("POST /v1/hygiene/supersede", s.handleHygieneSupersede)

	// Owner-only loopback routes (never exposed via MCP tools).
	s.mux.HandleFunc("GET /v1/doors/{space}/skip-rules", s.handleListDoorSkipRules)
	s.mux.HandleFunc("POST /v1/doors/{space}/skip-rules", s.handleAddDoorSkipRule)
	s.mux.HandleFunc("DELETE /v1/doors/{space}/skip-rules", s.handleDeleteDoorSkipRule)
	s.mux.HandleFunc("GET /v1/defense/webhook", s.handleGetDefenseWebhook)
	s.mux.HandleFunc("POST /v1/defense/webhook", s.handleSetDefenseWebhook)
	s.registerRuledOutRoutes()
}

func (s *Server) handleSpaceFragments(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	space := strings.TrimSpace(r.PathValue("space"))
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	res, err := s.App.SimulateView(r.Context(), service.ViewAsRequest{
		Space:         space,
		ViewerKind:    firstNonEmptyMCP(q.Get("as"), "owner"),
		ClientID:      strings.TrimSpace(q.Get("client")),
		ClearanceRoot: strings.TrimSpace(q.Get("keyring")),
		Query:         strings.TrimSpace(q.Get("q")),
		Domain:        strings.TrimSpace(q.Get("domain")),
		Zone:          strings.TrimSpace(q.Get("zone")),
		Limit:         limit,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSpaceViewAs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	space := strings.TrimSpace(r.PathValue("space"))
	var req service.ViewAsRequest
	if r.ContentLength != 0 {
		if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	if strings.TrimSpace(req.Space) == "" {
		req.Space = space
	}
	res, err := s.App.SimulateView(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFragmentLineage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	space := strings.TrimSpace(r.PathValue("space"))
	seq, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("seq")), 10, 64)
	if err != nil || seq <= 0 {
		writeErr(w, http.StatusBadRequest, errors.New("valid fragment seq > 0 is required"))
		return
	}
	rep, err := s.App.InspectFragmentLineage(r.Context(), space, seq)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleFragmentAuthority(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	space := strings.TrimSpace(r.PathValue("space"))
	seq, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("seq")), 10, 64)
	if err != nil || seq <= 0 {
		writeErr(w, http.StatusBadRequest, errors.New("valid fragment seq > 0 is required"))
		return
	}
	var req struct {
		Pinned *bool  `json:"pinned,omitempty"`
		Actor  string `json:"clientId,omitempty"`
	}
	if r.ContentLength != 0 {
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	pinned := true
	if req.Pinned != nil {
		pinned = *req.Pinned
	}
	actor := firstNonEmptyMCP(req.Actor, "owner")
	row, err := s.App.SetFragmentAuthority(r.Context(), actor, space, seq, pinned)
	if err != nil {
		writeErr(w, http.StatusForbidden, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pinned": pinned, "authority": row})
}

func (s *Server) handleListActiveLaw(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	space := strings.TrimSpace(r.PathValue("space"))
	if space == "" {
		space = memengine.PersonalSpace
	}
	laws := fragstore.ListActiveLawFragments(r.Context(), s.App.DB, space)
	auth := fragstore.ListAuthorityFragments(r.Context(), s.App.DB, space)
	if laws == nil {
		laws = []fragstore.ActiveLawRow{}
	}
	if auth == nil {
		auth = []fragstore.AuthorityFragmentRow{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"space":     space,
		"count":     len(laws),
		"activeLaw": laws,
		"authority": auth,
	})
}

func (s *Server) handlePromoteActiveLaw(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	space := strings.TrimSpace(r.PathValue("space"))
	var in service.PromoteActiveLawInput
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if strings.TrimSpace(in.Space) == "" {
		in.Space = space
	}
	res, err := s.App.PromoteFragmentToActiveLaw(r.Context(), "owner", in)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	s.publishEvent("rules", "promoted", map[string]any{"space": in.Space, "seq": in.Seq})
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListIssuedKeyRings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	space := strings.TrimSpace(r.PathValue("space"))
	if space == "*" || space == "all" {
		space = ""
	}
	items := fragstore.ListIssuedKeyRings(r.Context(), s.App.DB, space)
	if items == nil {
		items = []fragstore.IssuedKeyRingMeta{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "space": space, "count": len(items), "keyrings": items})
}

func (s *Server) handleRevokeIssuedKeyRing(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	space := strings.TrimSpace(r.PathValue("space"))
	var req struct {
		ClearanceRoot string `json:"clearanceRoot"`
		RotateEpoch   *bool  `json:"rotateEpoch,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	rot := true
	if req.RotateEpoch != nil {
		rot = *req.RotateEpoch
	}
	res, err := s.App.RevokeScopedBrainKeyRing(r.Context(), "owner", space, req.ClearanceRoot, rot)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDefenseDigest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	hours, _ := strconv.Atoi(q.Get("hours"))
	dig, err := s.App.BuildDefenseDigest(r.Context(), strings.TrimSpace(q.Get("space")), hours)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, dig)
}

func (s *Server) handleHygieneConfirm(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Space string `json:"space"`
		Seq   int64  `json:"seq"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.App.ConfirmNote(r.Context(), "owner", req.Space, req.Seq); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "space": req.Space, "seq": req.Seq})
}

func (s *Server) handleHygieneSupersede(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Space   string `json:"space"`
		Seq     int64  `json:"seq"`
		NewText string `json:"newText"`
		Reason  string `json:"reason"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.App.Supersede(r.Context(), "owner", req.Space, req.Seq, req.NewText, req.Reason)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListDoorSkipRules(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	space := firstNonEmptyMCP(r.PathValue("space"), memengine.PersonalSpace)
	rules := s.doorsManager().ListSkipRules(r.Context(), space)
	if rules == nil {
		rules = []doors.SkipRule{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "space": space, "count": len(rules), "rules": rules})
}

func (s *Server) handleAddDoorSkipRule(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	space := firstNonEmptyMCP(r.PathValue("space"), memengine.PersonalSpace)
	var in struct {
		Domain       string `json:"domain"`
		MatchKind    string `json:"matchKind"`
		LiteralOrHex string `json:"value"`
		Label        string `json:"label"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	sr, err := s.doorsManager().AddSkipRule(r.Context(), doors.SkipRule{
		Space:     space,
		Domain:    in.Domain,
		MatchKind: in.MatchKind,
		Label:     in.Label,
	}, in.LiteralOrHex)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if s.App != nil && s.App.Engine != nil {
		_, _, _ = s.App.Engine.CommitSystemAuditRecord(r.Context(), memengine.PoliciesShard, "door-skip-rule", map[string]any{
			"kind": "door-skip-rule", "action": "add", "rule": sr,
		}, false)
	}
	s.publishEvent("doors", "skip_rule_added", map[string]any{"space": space})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rule": sr})
}

func (s *Server) handleDeleteDoorSkipRule(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	space := firstNonEmptyMCP(r.PathValue("space"), memengine.PersonalSpace)
	var in struct {
		Domain     string `json:"domain"`
		MatchKind  string `json:"matchKind"`
		MatchValue string `json:"matchValue"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.doorsManager().RemoveSkipRule(r.Context(), space, in.Domain, in.MatchKind, in.MatchValue); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if s.App != nil && s.App.Engine != nil {
		_, _, _ = s.App.Engine.CommitSystemAuditRecord(r.Context(), memengine.PoliciesShard, "door-skip-rule", map[string]any{
			"kind": "door-skip-rule", "action": "remove", "space": space, "domain": in.Domain,
			"matchKind": in.MatchKind, "matchValue": in.MatchValue,
		}, false)
	}
	s.publishEvent("doors", "skip_rule_removed", map[string]any{"space": space})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "space": space})
}

func (s *Server) handleGetDefenseWebhook(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	cfg := s.doorsManager().GetDefenseWebhookConfig()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"enabled":        cfg.Enabled,
		"url":            cfg.URL,
		"hmacConfigured": strings.TrimSpace(cfg.HMACSecret) != "",
	})
}

func (s *Server) handleSetDefenseWebhook(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var in doors.DefenseWebhookConfig
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	cur := s.doorsManager().GetDefenseWebhookConfig()
	if strings.TrimSpace(in.HMACSecret) == "" && cur.HMACSecret != "" && in.Enabled {
		in.HMACSecret = cur.HMACSecret
	}
	cfg, err := s.doorsManager().ValidateDefenseWebhookConfig(in)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if s.App == nil || s.App.Engine == nil {
		writeErr(w, http.StatusServiceUnavailable, errors.New("engine unavailable"))
		return
	}
	if strings.TrimSpace(cfg.HMACSecret) != "" {
		if s.App.Port == nil {
			writeErr(w, http.StatusServiceUnavailable, errors.New("wallet port unavailable to seal webhook secret"))
			return
		}
		ct, encErr := s.App.Port.EncryptAtRest(r.Context(), "defense-webhook", []byte(cfg.HMACSecret))
		if encErr != nil {
			writeErr(w, http.StatusInternalServerError, fmt.Errorf("seal webhook secret: %w", encErr))
			return
		}
		safeCfg := map[string]any{
			"enabled":       cfg.Enabled,
			"url":           cfg.URL,
			"sealedHmacB64": base64.StdEncoding.EncodeToString(ct),
		}
		if _, _, err := s.App.Engine.CommitSystemAuditRecord(r.Context(), memengine.PoliciesShard, "defense-webhook-config", map[string]any{
			"kind": "defense-webhook-config", "config": safeCfg,
		}, false); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
	} else if _, _, err := s.App.Engine.CommitSystemAuditRecord(r.Context(), memengine.PoliciesShard, "defense-webhook-config", map[string]any{
		"kind": "defense-webhook-config", "config": map[string]any{"enabled": cfg.Enabled, "url": cfg.URL},
	}, false); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": cfg.Enabled, "url": cfg.URL, "hmacConfigured": strings.TrimSpace(cfg.HMACSecret) != ""})
}

func (s *Server) pinIngestedAuthorityFragments(ctx context.Context, repo string, res *ingest.Result) int {
	if s.App == nil || s.App.DB == nil || res == nil {
		return 0
	}
	sp := firstNonEmptyMCP(res.Repo, repo, memengine.PersonalSpace)
	recs, err := s.App.DB.ListFragments(sp)
	if err != nil {
		return 0
	}
	pinned := 0
	for _, r := range recs {
		if r.Forgotten || r.Level >= memengine.LockedNoteLevel || strings.HasPrefix(r.Class, "__nektar_") || r.Class == "retraction" {
			continue
		}
		if res.HeadCommit != "" && r.CommitHash != "" && r.CommitHash != res.HeadCommit {
			continue
		}
		if _, pErr := s.App.SetFragmentAuthority(ctx, "owner", sp, r.Seq, true); pErr == nil {
			pinned++
		}
	}
	return pinned
}

func (s *Server) handleRemember(w http.ResponseWriter, r *http.Request) {
	var req struct {
		memengine.RememberInput
		Space    string `json:"space"`
		ClientID string `json:"clientId"`
		DryRun   bool   `json:"dryRun"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	in := req.RememberInput
	if strings.TrimSpace(in.Shard) == "" && strings.TrimSpace(req.Space) != "" {
		in.Shard = strings.TrimSpace(req.Space)
	}
	in.Principal = nil
	in.PreserveTree = false
	in.TreeFileBytes = nil
	if in.Text == "" && len(in.Blob) > 0 {
		if !utf8.Valid(in.Blob) && in.Level < memengine.LockedNoteLevel {
			writeErr(w, http.StatusBadRequest, errors.New("remember: binary blob payload requires Vault Access Level"))
			return
		}
		if utf8.Valid(in.Blob) {
			in.Text = string(in.Blob)
			in.Blob = nil
		}
	}
	actor, isVerifiedUI := uisurface.ResolveHTTPMemoryCaller(r.Header.Get("X-Nektar-Client"), req.ClientID, s.hasVerifiedOwnerOriginOrSession(r))
	if isVerifiedUI {
		actor = firstNonEmptyMCP(r.Header.Get("X-Nektar-Client"), "owner")
	}
	if strings.TrimSpace(in.Source) == "" || (!isVerifiedUI && (strings.HasPrefix(strings.ToLower(strings.TrimSpace(in.Source)), "owner") || strings.HasPrefix(strings.ToLower(strings.TrimSpace(in.Source)), "human"))) {
		in.Source = actor
	}
	if req.DryRun {
		prev, pErr := s.App.PreviewRemember(r.Context(), actor, in)
		if pErr != nil {
			writeErr(w, http.StatusBadRequest, pErr)
			return
		}
		writeJSON(w, http.StatusOK, prev)
		return
	}
	res, err := s.App.Remember(r.Context(), actor, in)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRecall(w http.ResponseWriter, r *http.Request) {
	var req struct {
		service.RecallOptions
		Since string `json:"since,omitempty"`
		Until string `json:"until,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	opts := req.RecallOptions
	opts.OwnerView = false
	opts.IncludeLocked = false
	now := time.Now()
	if opts.SinceUnix == 0 && strings.TrimSpace(req.Since) != "" {
		ts, ok := fragstore.ParseFlexibleTimeBound(req.Since, now)
		if !ok {
			writeErr(w, http.StatusBadRequest, errors.New("invalid since time bound"))
			return
		}
		opts.SinceUnix = ts
	}
	if opts.UntilUnix == 0 && strings.TrimSpace(req.Until) != "" {
		ts, ok := fragstore.ParseFlexibleTimeBound(req.Until, now)
		if !ok {
			writeErr(w, http.StatusBadRequest, errors.New("invalid until time bound"))
			return
		}
		opts.UntilUnix = ts
	}
	opts.ClientID, _ = uisurface.ResolveHTTPMemoryCaller(r.Header.Get("X-Nektar-Client"), opts.ClientID, s.hasVerifiedOwnerOriginOrSession(r))
	s.publishClientActivity("access", "recall", opts.ClientID, map[string]any{"space": opts.Space})
	if strings.EqualFold(strings.TrimSpace(opts.Mode), "exhaustive") || strings.TrimSpace(opts.Cursor) != "" || strings.TrimSpace(opts.Partition) != "" {
		exRes, err := s.App.RecallExhaustive(r.Context(), opts)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, exRes)
		return
	}
	if opts.Explain {
		det, err := s.App.RecallDetailed(r.Context(), opts)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"count":        len(det.Notes),
			"notes":        s.App.EnrichRecallItemsWithOptions(r.Context(), det.Notes, opts.IncludeAnnotations),
			"explanations": det.Explanations,
			"suppressed":   det.Suppressed,
		})
		return
	}
	items, err := s.App.Recall(r.Context(), opts)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	enriched := s.App.EnrichRecallItemsWithOptions(r.Context(), items, opts.IncludeAnnotations)
	writeJSON(w, http.StatusOK, map[string]any{"count": len(enriched), "notes": enriched})
}

func (s *Server) handleIngest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ingest.Request
		Authority bool `json:"authority,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.App.Ingest(r.Context(), body.Request)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if body.Authority && !body.DryRun {
		s.pinIngestedAuthorityFragments(r.Context(), body.Repo, res)
	}
	writeJSON(w, http.StatusOK, res)
}

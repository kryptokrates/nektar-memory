package hooks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/epistemic"
	policy "github.com/kryptokrates/nektar-core/guard"
	memory "github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/dock"
	"github.com/kryptokrates/nektar-memory/internal/extract"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/speakeasy-api/agenthooks"

	"github.com/kryptokrates/nektar-core/protocol"
	"github.com/kryptokrates/nektar-core/sysutil"
)

const (
	// DefaultPostHookTimeout bounds post-tool trace capture and stop directive extraction.
	DefaultPostHookTimeout = 1500 * time.Millisecond
	// MaxInjectedContextBytes caps pre-hook context injection so agent prompts stay lean.
	MaxInjectedContextBytes = 1800
)

// PrefetchRequest asks the Nektar backend for relevant Space notes + standing personal preferences.
type PrefetchRequest struct {
	ClientID    string
	Space       string
	Query       string
	CWD         string
	ActiveFiles []string
	Limit       int
}

// PrefetchNote is one recalled Note formatted for pre-hook context injection.
type PrefetchNote struct {
	Space     string `json:"shard"`
	Seq       int64  `json:"seq"`
	Class     string `json:"class,omitempty"`
	Stratum   string `json:"stratum,omitempty"`
	DriftNote string `json:"driftNote,omitempty"`
	Text      string `json:"text"`
}

func prefetchStratumRank(n PrefetchNote) int {
	if n.Class == "active_law" {
		return 0
	}
	switch strings.ToLower(strings.TrimSpace(n.Stratum)) {
	case epistemic.StratumPrimary:
		return 1
	case epistemic.StratumVerified:
		return 2
	case epistemic.StratumAgent:
		return 3
	}
	if epistemic.IsVerifiedFragmentClass(n.Class) {
		return 2
	}
	if n.Class == "agent_note" {
		return 3
	}
	return 1
}

func sortPrefetchNotesByEpistemicPriority(notes []PrefetchNote) {
	sort.SliceStable(notes, func(i, j int) bool {
		return prefetchStratumRank(notes[i]) < prefetchStratumRank(notes[j])
	})
}

// PrefetchResponse carries authorized recalled Notes or Paused=true when the user paused this app.
type PrefetchResponse struct {
	Paused bool
	Notes  []PrefetchNote
}

// Backend abstracts Nektar memory operations for the Tier-1 agenthooks runner (implemented by both
// InProcessBackend for direct store/tests and DaemonHTTPBackend for <150ms loopback calls).
type Backend interface {
	ResolveSpaceForCWD(cwd string) string
	ClientPolicy(ctx context.Context, clientID string) (paused bool, guardSecrets bool, allowSpace func(string) bool)
	Prefetch(ctx context.Context, req PrefetchRequest) (*PrefetchResponse, error)
	AppendTrace(ctx context.Context, in memory.AppendTraceInput) (*memory.AppendTraceResult, error)
	SaveDirectives(ctx context.Context, clientID, sessionID string, dirs []extract.ExtractedDirective, derivedFromTraceID string) (int, error)
	CaptureSession(ctx context.Context, cap memindex.SessionCapsule) error
}

// InProcessBackend executes hook operations directly against an in-memory/local *memory.Service.
type InProcessBackend struct {
	Mem            *memory.Service
	RememberNote   func(ctx context.Context, clientID string, in memory.RememberInput) (*memory.RememberResult, error)
	Index          *memindex.Index
	Grace          *extract.GraceQueue
	PolicyLookup   func(clientID string) (paused bool, guardSecrets bool, allowSpace func(string) bool)
	OnWorkPromoted func(ctx context.Context, space, sessionID, cwd string) string
	BuildPRProof   func(ctx context.Context, space, sessionID, cwd string) (string, int, error)
}

// NewInProcessBackend wraps mem and an optional 5-minute Undo GraceQueue.
func NewInProcessBackend(mem *memory.Service, grace *extract.GraceQueue) *InProcessBackend {
	return NewInProcessBackendWithIndex(mem, nil, grace)
}

// NewInProcessBackendWithIndex wraps mem, an optional FTS5/session Index, and a 5-minute Undo GraceQueue.
func NewInProcessBackendWithIndex(mem *memory.Service, idx *memindex.Index, grace *extract.GraceQueue) *InProcessBackend {
	if grace == nil {
		grace = extract.NewGraceQueue(extract.AutoCaptureUndoGraceWindow)
	}
	if mem != nil {
		mem.SetAnchorHoldCheck(grace.IsNoteHeldFromAnchor)
	}
	return &InProcessBackend{Mem: mem, Index: idx, Grace: grace}
}

func (b *InProcessBackend) ResolveSpaceForCWD(cwd string) string {
	if b != nil && b.Mem != nil {
		sp := b.Mem.ResolveWorkspaceMemoryForCWD(cwd)
		if sp != "" && sp != "default" {
			return sp
		}
	}
	if root := memory.FindProjectRoot(cwd); root != "" {
		if slug := memory.ProjectSlug(root); slug != "" {
			return memory.ProjectSpacePrefix + slug
		}
	}
	return memory.PersonalSpace
}

func (b *InProcessBackend) ClientPolicy(_ context.Context, clientID string) (bool, bool, func(string) bool) {
	if b != nil && b.PolicyLookup != nil {
		return b.PolicyLookup(clientID)
	}
	return false, true, nil
}

func (b *InProcessBackend) Prefetch(ctx context.Context, req PrefetchRequest) (*PrefetchResponse, error) {
	if b == nil || b.Mem == nil {
		return &PrefetchResponse{}, nil
	}
	paused, _, allowFn := b.ClientPolicy(ctx, req.ClientID)
	if paused {
		return &PrefetchResponse{Paused: true}, nil
	}
	limit := req.Limit
	if limit <= 0 {
		limit = 5
	}
	p := policy.Principal{Type: "Agent", ID: "dock:" + req.ClientID, Level: memory.DefaultPrivateNoteLevel}
	var notes []PrefetchNote
	seen := make(map[string]bool)
	if b.Index != nil && strings.TrimSpace(req.CWD) != "" && req.Space != "" && req.Space != memory.PersonalSpace {
		_ = b.Index.BindSpaceRepoRoot(ctx, req.Space, req.CWD)
	}
	addItems := func(items []memory.RecalledFragment) {
		for _, it := range items {
			if allowFn != nil && !allowFn(it.Shard) {
				continue
			}
			key := fmt.Sprintf("%s#%d", it.Shard, it.Seq)
			if seen[key] {
				continue
			}
			var driftBanner string
			if b.Index != nil && it.Seq > 0 {
				fr := b.Index.EvaluateNoteFreshness(ctx, it.Shard, it.Seq, it.CreatedAt, req.CWD)
				if fr.Status == memindex.FreshnessStale || fr.Status == memindex.FreshnessUnverifiedAged {
					continue // Suppress deleted-file stale memories & aged uncorroborated agent claims from silent prompt injection
				}
				driftBanner = memindex.FormatDriftWarningBanner(fr)
			}
			seen[key] = true
			if b.Index != nil && it.Class == "work_proof" && it.Seq > 0 {
				rCtx, rCancel := context.WithTimeout(context.WithoutCancel(ctx), 500*time.Millisecond)
				b.Index.IncrementPromotedSessionReuse(rCtx, it.Shard, it.Seq)
				rCancel()
			}
			stratum := b.resolveInProcessPrefetchStratum(ctx, it.Shard, it.Seq, it.Class)
			notes = append(notes, PrefetchNote{Space: it.Shard, Seq: it.Seq, Class: it.Class, Stratum: stratum, DriftNote: driftBanner, Text: it.Text})
		}
	}
	if req.Space != "" && req.Space != memory.PersonalSpace && b.Index != nil {
		for _, g := range fragstore.ListActiveLawFragments(ctx, b.Index.StoreDB(), req.Space) {
			key := fmt.Sprintf("law:%s#%d:%s", g.Shard, g.Seq, g.RuleHash)
			if seen[key] {
				continue
			}
			seen[key] = true
			notes = append(notes, PrefetchNote{
				Space: g.Shard,
				Seq:   g.Seq,
				Class: "active_law",
				Text:  fmt.Sprintf("[ENFORCED GATE %s#%d (%s) — mechanically enforced by nektar gate: %s]", g.Shard, g.Seq, g.TemplateKind, g.TargetPattern),
			})
			if len(notes) >= 3 {
				break
			}
		}
	}
	if req.Space != "" && req.Space != memory.PersonalSpace {
		addItems(b.recallSpaceHybridOrFallback(ctx, req.Space, req, p, limit))
	}
	addItems(b.recallSpaceHybridOrFallback(ctx, memory.PersonalSpace, PrefetchRequest{Query: req.Query}, p, 3))
	sortPrefetchNotesByEpistemicPriority(notes)
	return &PrefetchResponse{Notes: notes}, nil
}

func (b *InProcessBackend) AppendTrace(ctx context.Context, in memory.AppendTraceInput) (*memory.AppendTraceResult, error) {
	if b == nil || b.Mem == nil {
		return nil, errors.New("hooks: memory service unavailable")
	}
	paused, _, allowFn := b.ClientPolicy(ctx, strings.TrimPrefix(in.Client, "dock:"))
	if paused {
		return nil, nil
	}
	if allowFn != nil && !allowFn(in.Space) {
		return nil, nil
	}
	return b.Mem.AppendTrace(ctx, in)
}

func (b *InProcessBackend) SaveDirectives(ctx context.Context, clientID, sessionID string, dirs []extract.ExtractedDirective, derivedFromTraceID string) (int, error) {
	if b == nil || b.Mem == nil || len(dirs) == 0 {
		return 0, nil
	}
	paused, _, allowFn := b.ClientPolicy(ctx, clientID)
	if paused {
		return 0, nil
	}
	saved := 0
	var derived []string
	if derivedFromTraceID != "" {
		derived = []string{derivedFromTraceID}
	}
	for _, d := range dirs {
		if allowFn != nil && !allowFn(d.Space) {
			continue
		}
		var captureID string
		if b.Grace != nil {
			ent, ok := b.Grace.RegisterDirective(sessionID, d)
			if !ok {
				continue
			}
			captureID = ent.ID
		}
		res, err := b.rememberNote(ctx, "hook:"+clientID, memory.RememberInput{
			Shard:          d.Space,
			Text:           d.QuarantinedText(),
			Class:          d.Class,
			Level:          memory.ResolveUserNoteLevel(d.Level, false, "", d.Locked),
			Source:         "hook:" + clientID,
			SessionID:      sessionID,
			DerivedFromIDs: derived,
		})
		if err == nil && res != nil {
			if b.Grace != nil && captureID != "" {
				b.Grace.BindNoteSeq(captureID, res.Seq)
			}
			saved++
		}
	}
	return saved, nil
}

// CaptureSession stores or merges a passive coding-session capsule into b.Index when available.
func (b *InProcessBackend) CaptureSession(ctx context.Context, cap memindex.SessionCapsule) error {
	if b == nil || b.Index == nil || strings.TrimSpace(cap.SessionID) == "" {
		return nil
	}
	paused, _, allowFn := b.ClientPolicy(ctx, cap.Client)
	if paused {
		return nil
	}
	if allowFn != nil && !allowFn(cap.Space) {
		return nil
	}
	return b.Index.UpsertSessionCapsule(ctx, cap)
}

// ProbeDaemonHTTPBackend probes a running loopback nektar-memory daemon (`/v1/health`).
func ProbeDaemonHTTPBackend(ctx context.Context, baseURL, authToken string) (*DaemonHTTPBackend, bool) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return nil, false
	}
	probeBudget := ResolveDaemonProbeTimeout()
	pCtx, cancel := context.WithTimeout(ctx, probeBudget)
	defer cancel()
	hc := &http.Client{Timeout: probeBudget}
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, base+"/v1/health", nil)
	if err != nil {
		return nil, false
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	var payload struct {
		OK  bool   `json:"ok"`
		App string `json:"app"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&payload) != nil || !payload.OK {
		return nil, false
	}
	return NewDaemonHTTPBackend(base, authToken, ""), true
}

// DaemonHTTPBackend talks to a live loopback Nektar daemon (`127.0.0.1:18422`) using a bearer token.
type DaemonHTTPBackend struct {
	BaseURL    string
	OperatorTk string
	DockToken  string
	HTTP       *http.Client
}

// NewDaemonHTTPBackend creates a fast loopback HTTP hook client.
func NewDaemonHTTPBackend(baseURL, operatorToken, dockToken string) *DaemonHTTPBackend {
	return &DaemonHTTPBackend{
		BaseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		OperatorTk: strings.TrimSpace(operatorToken),
		DockToken:  strings.TrimSpace(dockToken),
		HTTP:       &http.Client{Timeout: 2 * time.Second},
	}
}

func (d *DaemonHTTPBackend) ResolveSpaceForCWD(cwd string) string {
	if root := memory.FindProjectRoot(cwd); root != "" {
		if slug := memory.ProjectSlug(root); slug != "" {
			return memory.ProjectSpacePrefix + slug
		}
	}
	return memory.PersonalSpace
}

func (d *DaemonHTTPBackend) tokenForClient(clientID string) string {
	if d.DockToken != "" && clientID != "" {
		return sysutil.DeriveClientDockToken(d.DockToken, clientID)
	}
	if d.DockToken != "" {
		return d.DockToken
	}
	return d.OperatorTk
}

func (d *DaemonHTTPBackend) doJSON(ctx context.Context, clientID, method, path string, useOperator bool, body any) ([]byte, int, error) {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, d.BaseURL+path, rdr)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if clientID != "" {
		req.Header.Set("X-Nektar-Client", clientID)
	}
	tok := d.tokenForClient(clientID)
	if useOperator && d.OperatorTk != "" {
		tok = d.OperatorTk
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := d.HTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	_ = resp.Body.Close()
	return out, resp.StatusCode, nil
}

func (d *DaemonHTTPBackend) ClientPolicy(ctx context.Context, clientID string) (bool, bool, func(string) bool) {
	if d == nil || d.BaseURL == "" || d.OperatorTk == "" {
		return false, true, nil
	}
	raw, code, err := d.doJSON(ctx, clientID, http.MethodGet, "/v1/dock/grants", true, nil)
	if err != nil || code != http.StatusOK {
		return false, true, nil
	}
	var parsed struct {
		Grants map[string]struct {
			Paused       bool `json:"paused"`
			GuardSecrets bool `json:"guardSecrets"`
		} `json:"grants"`
	}
	if json.Unmarshal(raw, &parsed) != nil {
		return false, true, nil
	}
	g, ok := parsed.Grants[sysutil.NormalizeDockClientID(clientID)]
	if !ok {
		return false, true, nil
	}
	return g.Paused, g.GuardSecrets, nil
}

func (d *DaemonHTTPBackend) Prefetch(ctx context.Context, req PrefetchRequest) (*PrefetchResponse, error) {
	if d == nil || d.BaseURL == "" {
		return &PrefetchResponse{}, nil
	}
	var notes []PrefetchNote
	seen := make(map[string]bool)
	fetchSpace := func(space, cwd string, activeFiles []string, limit int) (paused bool) {
		raw, code, err := d.doJSON(ctx, req.ClientID, http.MethodPost, "/v1/recall", true, map[string]any{
			"clientId":      req.ClientID,
			"space":         space,
			"query":         req.Query,
			"cwd":           cwd,
			"activeFiles":   activeFiles,
			"limit":         limit,
			"includeGraph":  true,
			"excludeStale":  true,
			"annotateDrift": true,
		})
		if err != nil || code != http.StatusOK {
			return false
		}
		var resp struct {
			Paused bool           `json:"paused"`
			Items  []PrefetchNote `json:"items"`
			Notes  []PrefetchNote `json:"notes"`
		}
		if json.Unmarshal(raw, &resp) != nil {
			return false
		}
		if resp.Paused {
			return true
		}
		candidates := resp.Notes
		if len(candidates) == 0 {
			candidates = resp.Items
		}
		for _, it := range candidates {
			key := fmt.Sprintf("%s#%d", it.Space, it.Seq)
			if !seen[key] && strings.TrimSpace(it.Text) != "" {
				seen[key] = true
				notes = append(notes, it)
			}
		}
		return false
	}
	if req.Space != "" && req.Space != memory.PersonalSpace {
		if fetchSpace(req.Space, req.CWD, req.ActiveFiles, max(req.Limit, 4)) {
			return &PrefetchResponse{Paused: true}, nil
		}
	}
	if fetchSpace(memory.PersonalSpace, "", nil, 3) {
		return &PrefetchResponse{Paused: true}, nil
	}
	sortPrefetchNotesByEpistemicPriority(notes)
	return &PrefetchResponse{Notes: notes}, nil
}

func (d *DaemonHTTPBackend) AppendTrace(ctx context.Context, in memory.AppendTraceInput) (*memory.AppendTraceResult, error) {
	if d == nil || d.BaseURL == "" {
		return nil, nil
	}
	cid := strings.TrimPrefix(in.Client, "dock:")
	raw, code, err := d.doJSON(ctx, cid, http.MethodPost, "/v1/hooks/trace", true, in)
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var res memory.AppendTraceResult
	_ = json.Unmarshal(raw, &res)
	return &res, nil
}

func (d *DaemonHTTPBackend) SaveDirectives(ctx context.Context, clientID, sessionID string, dirs []extract.ExtractedDirective, derivedFromTraceID string) (int, error) {
	if d == nil || d.BaseURL == "" || len(dirs) == 0 {
		return 0, nil
	}
	raw, code, err := d.doJSON(ctx, clientID, http.MethodPost, "/v1/hooks/autocapture", true, map[string]any{
		"clientId":           clientID,
		"sessionId":          sessionID,
		"directives":         dirs,
		"derivedFromTraceId": derivedFromTraceID,
	})
	if err == nil && code == http.StatusOK {
		var resp struct {
			Saved int `json:"saved"`
		}
		_ = json.Unmarshal(raw, &resp)
		return resp.Saved, nil
	}
	if err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("hooks: /v1/hooks/autocapture returned HTTP %d", code)
}

func (d *DaemonHTTPBackend) CaptureSession(ctx context.Context, cap memindex.SessionCapsule) error {
	if d == nil || d.BaseURL == "" || strings.TrimSpace(cap.SessionID) == "" {
		return nil
	}
	_, code, err := d.doJSON(ctx, cap.Client, http.MethodPost, "/v1/sessions/capture", true, cap)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("hooks: session capture returned HTTP %d", code)
	}
	return nil
}

// FormatInjectedContext renders prefetched Notes into a compact, epistemic-tagged block.
func FormatInjectedContext(notes []PrefetchNote) string {
	if len(notes) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("[Nektar Memory — reuse [VERIFIED] repo fixes before inventing new code; recorded != objective truth]\n")
	added := 0
	for _, n := range notes {
		badge, txt := CompactNotePreviewAndBadge(n)
		if txt == "" {
			continue
		}
		if n.DriftNote != "" && !strings.HasPrefix(txt, "[⚠") {
			txt = n.DriftNote + txt
		}
		if len(txt) > 260 {
			txt = txt[:257] + "..."
		}
		line := fmt.Sprintf("- [%s#%d] %s %s\n", n.Space, n.Seq, badge, txt)
		if sb.Len()+len(line) > MaxInjectedContextBytes {
			break
		}
		sb.WriteString(line)
		added++
	}
	if added == 0 {
		return ""
	}
	return strings.TrimSpace(sb.String())
}

func resolveEventClientAndSession(ev *agenthooks.Event) (clientID, sessionID, cwd string) {
	clientID = dock.DockClientForProvider(ev.Provider)
	if clientID == "" {
		clientID = "claude"
	}
	cwd = strings.TrimSpace(ev.Session.CWD)
	if cwd == "" && len(ev.Session.WorkspaceRoots) > 0 {
		cwd = strings.TrimSpace(ev.Session.WorkspaceRoots[0])
	}
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	sessionID = strings.TrimSpace(ev.Session.ID)
	if sessionID == "" {
		sum := sha256.Sum256([]byte(clientID + "\x00" + cwd))
		sessionID = "sess-" + hex.EncodeToString(sum[:8])
	}
	return clientID, sessionID, cwd
}

func makeSessionStartHandler(b Backend) func(context.Context, *agenthooks.SessionStartEvent) (agenthooks.SessionStartDecision, error) {
	return func(ctx context.Context, e *agenthooks.SessionStartEvent) (agenthooks.SessionStartDecision, error) {
		if b == nil || e.Backfilled {
			return agenthooks.ContinueSession(), nil
		}
		pCtx, cancel := context.WithTimeout(ctx, ResolvePreHookTimeout())
		defer cancel()

		clientID, sessionID, cwd := resolveEventClientAndSession(&e.Event)
		space := b.ResolveSpaceForCWD(cwd)
		resp, err := b.Prefetch(pCtx, PrefetchRequest{ClientID: clientID, Space: space, CWD: cwd, Limit: 5})
		if err != nil || resp == nil || resp.Paused {
			return agenthooks.ContinueSession(), nil
		}
		injected := FormatInjectedContext(resp.Notes)
		tCtx, tCancel := context.WithTimeout(ctx, DefaultPostHookTimeout)
		defer tCancel()
		_, _ = b.AppendTrace(tCtx, memory.AppendTraceInput{
			Space:       space,
			SessionID:   sessionID,
			Client:      "dock:" + clientID,
			EventKind:   protocol.TraceEventSessionStart,
			InputBytes:  []byte(e.Source),
			OutputBytes: []byte(injected),
			Summary:     fmt.Sprintf("SessionStart (%s, %d notes)", space, len(resp.Notes)),
		})
		if injected != "" {
			return agenthooks.ContinueSession().WithContext(injected), nil
		}
		return agenthooks.ContinueSession(), nil
	}
}

func makePromptSubmittedHandler(b Backend) func(context.Context, *agenthooks.PromptEvent) (agenthooks.PromptDecision, error) {
	return func(ctx context.Context, e *agenthooks.PromptEvent) (agenthooks.PromptDecision, error) {
		if b == nil || e.Backfilled {
			return agenthooks.AcceptPrompt(), nil
		}
		pCtx, cancel := context.WithTimeout(ctx, ResolvePreHookTimeout())
		defer cancel()

		clientID, sessionID, cwd := resolveEventClientAndSession(&e.Event)
		space := b.ResolveSpaceForCWD(cwd)
		cleanPrompt, hadSecret, _ := RedactAndClassifyBytes(pCtx, []byte(e.Prompt))
		resp, err := b.Prefetch(pCtx, PrefetchRequest{
			ClientID: clientID,
			Space:    space,
			Query:    string(cleanPrompt),
			CWD:      cwd,
			Limit:    5,
		})
		if err != nil || resp == nil || resp.Paused {
			return agenthooks.AcceptPrompt(), nil
		}
		deadEnds := CollectAndMergeDeadEnds(pCtx, b, space, string(cleanPrompt), sessionID)
		injected := FormatInjectedContextWithDeadEnds(resp.Notes, deadEnds)
		citedRefs := make([]string, 0, len(resp.Notes))
		for _, n := range resp.Notes {
			citedRefs = append(citedRefs, fmt.Sprintf("%s#%d", n.Space, n.Seq))
		}
		tCtx, tCancel := context.WithTimeout(ctx, DefaultPostHookTimeout)
		defer tCancel()
		if dirs := extract.ExtractDirectives(e.Prompt, space); len(dirs) > 0 {
			_, _ = b.SaveDirectives(tCtx, clientID, sessionID, dirs, "")
		}
		if goal := strings.TrimSpace(string(cleanPrompt)); goal != "" {
			if len(goal) > 240 {
				goal = goal[:237] + "..."
			}
			_ = b.CaptureSession(tCtx, memindex.SessionCapsule{
				SessionID:  sessionID,
				Client:     clientID,
				Space:      space,
				CWD:        cwd,
				PromptGoal: goal,
			})
		}
		_, _ = b.AppendTrace(tCtx, memory.AppendTraceInput{
			Space:          space,
			SessionID:      sessionID,
			Client:         "dock:" + clientID,
			EventKind:      protocol.TraceEventPromptPrefetch,
			InputBytes:     cleanPrompt,
			OutputBytes:    []byte(injected),
			DerivedFromIDs: citedRefs,
			HasSecret:      hadSecret,
			Summary:        fmt.Sprintf("PromptPrefetch (%d notes recalled)", len(resp.Notes)),
		})
		if injected != "" {
			dec := agenthooks.AcceptPrompt().WithContext(injected)
			if sysMsg := formatPromptRecallSystemMessage(resp.Notes); sysMsg != "" {
				dec = dec.WithSystemMessage(sysMsg)
			}
			return dec, nil
		}
		return agenthooks.AcceptPrompt(), nil
	}
}

func makeToolPreHandler(b Backend) func(context.Context, *agenthooks.ToolPreEvent) (agenthooks.ToolPreDecision, error) {
	return func(ctx context.Context, e *agenthooks.ToolPreEvent) (agenthooks.ToolPreDecision, error) {
		if b == nil || e.Backfilled {
			return agenthooks.NoDecision(), nil
		}
		pCtx, cancel := context.WithTimeout(ctx, ResolvePreHookTimeout())
		defer cancel()
		clientID, sessionID, cwd := resolveEventClientAndSession(&e.Event)
		if blocked, reason := CheckFreezePreTool(cwd, e.Tool); blocked {
			return agenthooks.Deny(reason), nil
		}
		if blocked, reason := CheckTDDPreTool(pCtx, b, sessionID, e.Tool); blocked {
			return agenthooks.Deny(reason), nil
		}
		if isFileMutatingTool(e.Tool) {
			return agenthooks.NoDecision(), nil
		}
		switch strings.ToLower(strings.TrimSpace(string(e.Tool.Canonical))) {
		case "read", "file_read", "search", "grep", "glob", "ls", "list_dir":
			return agenthooks.NoDecision(), nil
		}
		_, guardSecrets, _ := b.ClientPolicy(pCtx, clientID)
		if !guardSecrets {
			return agenthooks.NoDecision(), nil
		}
		if blocked, reason := ContainsOutboundSecretExfil(pCtx, e.Tool.Input); blocked {
			space := b.ResolveSpaceForCWD(cwd)
			_ = b.CaptureSession(pCtx, memindex.SessionCapsule{
				SessionID:         sessionID,
				Client:            clientID,
				Space:             space,
				CWD:               cwd,
				DiscardedAttempts: []string{"blocked secret exfil (" + e.Tool.Name + ")"},
				IncomingSteps: []memindex.CapsuleTrajectoryStep{{
					Kind:   string(extract.StepGateDenied),
					Tool:   e.Tool.Name,
					Target: "outbound_secret_exfil",
					Unix:   time.Now().Unix(),
				}},
			})
			return agenthooks.Deny(reason), nil
		}
		return agenthooks.NoDecision(), nil
	}
}

func makeToolDoneHandler(b Backend) func(context.Context, *agenthooks.ToolPostEvent) (agenthooks.ToolPostDecision, error) {
	return func(ctx context.Context, e *agenthooks.ToolPostEvent) (agenthooks.ToolPostDecision, error) {
		if b == nil || e.Backfilled {
			return agenthooks.Observed(), nil
		}
		if e.Tool.MCP != nil && strings.EqualFold(e.Tool.MCP.Server, "nektar") && e.Tool.MCP.Tool == "recall" {
			return agenthooks.Observed(), nil
		}
		tCtx, cancel := context.WithTimeout(ctx, DefaultPostHookTimeout)
		defer cancel()

		clientID, sessionID, cwd := resolveEventClientAndSession(&e.Event)
		space := b.ResolveSpaceForCWD(cwd)
		summary, rawPayload := SummarizeAndDiffToolPost(e.Tool.Name, e.Tool.Input, e.Output, cwd)
		cleanIn, inSecret, _ := RedactAndClassifyBytes(tCtx, e.Tool.Input)
		cleanPayload, outSecret, _ := RedactAndClassifyBytes(tCtx, rawPayload)
		cleanSumBytes, sumSecret, _ := RedactAndClassifyBytes(tCtx, []byte(summary))

		trRes, _ := b.AppendTrace(tCtx, memory.AppendTraceInput{
			Space:        space,
			SessionID:    sessionID,
			Client:       "dock:" + clientID,
			EventKind:    protocol.TraceEventPostTool,
			ToolName:     e.Tool.Name,
			InputBytes:   cleanIn,
			OutputBytes:  cleanPayload,
			PayloadBytes: cleanPayload,
			Summary:      string(cleanSumBytes),
			HasSecret:    inSecret || outSecret || sumSecret,
		})
		if !isSubagentHookEvent(&e.Event) {
			var traceHash string
			if trRes != nil {
				traceHash = trRes.TransitionHash
			}
			failed := e.Failed || strings.TrimSpace(e.Error) != ""
			if stepCap, ok := buildStepSessionCapsule(
				sessionID, clientID, space, cwd, e.Tool.Name,
				cleanIn, cleanPayload, string(cleanSumBytes), failed, traceHash,
			); ok {
				_ = b.CaptureSession(tCtx, stepCap)
			}
			if !failed && e.Tool.Canonical == agenthooks.ToolShell {
				if prMsg := maybeAutoAttachGitHubPRProof(ctx, b, prAutoAttachInput{
					ClientID:   clientID,
					SessionID:  sessionID,
					Space:      space,
					CWD:        cwd,
					ToolInput:  cleanIn,
					ToolOutput: e.Output,
				}); prMsg != "" {
					return agenthooks.Observed().WithSystemMessage(prMsg), nil
				}
			}
		}
		if inSecret || outSecret {
			if sysMsg := formatSecretScrubSystemMessage(e.Tool.Name); sysMsg != "" {
				return agenthooks.Observed().WithSystemMessage(sysMsg), nil
			}
		}
		return agenthooks.Observed(), nil
	}
}

func isSubagentHookEvent(ev *agenthooks.Event) bool {
	if strings.TrimSpace(os.Getenv("NEKTAR_SUBAGENT")) == "1" {
		return true
	}
	if ev == nil {
		return false
	}
	sid := strings.ToLower(strings.TrimSpace(ev.Session.ID))
	return strings.HasPrefix(sid, "subagent-") || strings.HasPrefix(sid, "sub-") || strings.HasPrefix(sid, "cron-")
}

func extractLatestProgressLineFromNotes(notes []PrefetchNote) string {
	latest := ""
	for _, n := range notes {
		inFence := false
		for rawLine := range strings.SplitSeq(strings.ReplaceAll(n.Text, "\r\n", "\n"), "\n") {
			t := strings.TrimSpace(rawLine)
			if strings.HasPrefix(t, "```") {
				inFence = !inFence
				continue
			}
			if !inFence && strings.HasPrefix(t, "::PROGRESS{") && strings.HasSuffix(t, "}") {
				latest = t
			}
		}
	}
	return latest
}

func makeCompactPreHandler(b Backend) func(context.Context, *agenthooks.CompactEvent) error {
	return func(ctx context.Context, e *agenthooks.CompactEvent) error {
		if b == nil || e.Backfilled || isSubagentHookEvent(&e.Event) {
			return nil
		}
		tCtx, cancel := context.WithTimeout(ctx, DefaultPostHookTimeout)
		defer cancel()

		clientID, sessionID, cwd := resolveEventClientAndSession(&e.Event)
		space := b.ResolveSpaceForCWD(cwd)
		cleanInst, hadSecret, _ := RedactAndClassifyBytes(tCtx, []byte(e.Instructions))

		// Preserve active `::PROGRESS{...}` verbatim across context compaction!
		progressLine := ""
		if pf, pfErr := b.Prefetch(tCtx, PrefetchRequest{
			ClientID: clientID,
			Space:    space,
			Query:    "::PROGRESS",
			Limit:    8,
		}); pfErr == nil && pf != nil {
			progressLine = extractLatestProgressLineFromNotes(pf.Notes)
		}
		outPayload := cleanInst
		summary := "PreCompact checkpoint (" + firstNonEmptyStr(e.Trigger, "auto") + ")"
		if progressLine != "" {
			if len(outPayload) > 0 {
				outPayload = append(outPayload, '\n')
			}
			outPayload = append(outPayload, []byte("[PRESERVED_PROGRESS] "+progressLine)...)
			summary += " — preserved " + progressLine
		}
		_, _ = b.AppendTrace(tCtx, memory.AppendTraceInput{
			Space:       space,
			SessionID:   sessionID,
			Client:      "dock:" + clientID,
			EventKind:   protocol.TraceEventPreCompact,
			InputBytes:  []byte(e.Trigger),
			OutputBytes: outPayload,
			HasSecret:   hadSecret,
			Summary:     summary,
		})
		msgs := collectSessionMessagesFromTranscript(e.Provider, e.Session.TranscriptPath)
		draft := extract.SynthesizeSessionCapsule(extract.SessionTranscriptInput{
			SessionID: sessionID,
			Client:    clientID,
			Space:     space,
			CWD:       cwd,
			Messages:  msgs,
		})
		if draft.OutcomeSummary == "" && progressLine != "" {
			draft.OutcomeSummary = progressLine
		}
		if draft.PromptGoal != "" || draft.OutcomeSummary != "" {
			_ = b.CaptureSession(tCtx, memindex.SessionCapsule{
				SessionID:      sessionID,
				Client:         clientID,
				Space:          space,
				CWD:            cwd,
				PromptGoal:     draft.PromptGoal,
				OutcomeSummary: draft.OutcomeSummary,
			})
		}
		_ = maybeAutoPromoteBackendSession(tCtx, b, clientID, sessionID)
		return nil
	}
}

func makeStopHandler(b Backend) func(context.Context, *agenthooks.StopEvent) (agenthooks.StopDecision, error) {
	return func(ctx context.Context, e *agenthooks.StopEvent) (agenthooks.StopDecision, error) {
		// Subagent Read-Only Fence: subagents and cron workers NEVER auto-mutate the Owner's Space on Stop!
		if b == nil || e.Backfilled || isSubagentHookEvent(&e.Event) {
			return agenthooks.Finish(), nil
		}
		tCtx, cancel := context.WithTimeout(ctx, DefaultPostHookTimeout)
		defer cancel()

		clientID, sessionID, cwd := resolveEventClientAndSession(&e.Event)
		if contInst := CheckVerifyBeforeStop(tCtx, b, e, sessionID); contInst != "" {
			return agenthooks.ContinueWith(contInst), nil
		}
		space := b.ResolveSpaceForCWD(cwd)
		userCorpus := collectUserPromptsFromTranscript(e.Provider, e.Session.TranscriptPath)
		if userCorpus != "" {
			dirs := extract.ExtractDirectives(userCorpus, space)
			if len(dirs) > 0 {
				_, _ = b.SaveDirectives(tCtx, clientID, sessionID, dirs, "")
			}
		}
		msgs := collectSessionMessagesFromTranscript(e.Provider, e.Session.TranscriptPath)
		if len(msgs) > 0 {
			draft := extract.SynthesizeSessionCapsule(extract.SessionTranscriptInput{
				SessionID: sessionID,
				Client:    clientID,
				Space:     space,
				CWD:       cwd,
				Messages:  msgs,
			})
			if draft.PromptGoal != "" || draft.OutcomeSummary != "" {
				_ = b.CaptureSession(tCtx, memindex.SessionCapsule{
					SessionID:      sessionID,
					Client:         clientID,
					Space:          space,
					CWD:            cwd,
					PromptGoal:     draft.PromptGoal,
					OutcomeSummary: draft.OutcomeSummary,
				})
			}
		} else if fm := strings.TrimSpace(e.FinalMessage); fm != "" {
			cleanFM, _, _ := RedactAndClassifyBytes(tCtx, []byte(fm))
			outSum := strings.TrimSpace(string(cleanFM))
			if len(outSum) > 360 {
				outSum = outSum[:357] + "..."
			}
			_ = b.CaptureSession(tCtx, memindex.SessionCapsule{SessionID: sessionID, Client: clientID, Space: space, CWD: cwd, OutcomeSummary: outSum})
		}
		promo := maybeAutoPromoteBackendSession(tCtx, b, clientID, sessionID)
		if sysMsg := formatAutoPromoteSystemMessage(promo); sysMsg != "" {
			return agenthooks.Finish().WithSystemMessage(sysMsg), nil
		}
		return agenthooks.Finish(), nil
	}
}

// NewRunner constructs Nektar's Tier-1 universal agenthooks.Runner across all 10 coding-agent providers.
func NewRunner(b Backend) *agenthooks.Runner {
	r := agenthooks.New(
		agenthooks.WithoutMCPResolution(),
		agenthooks.WithoutMCPListFallback(),
		agenthooks.WithPolicy(agenthooks.Policy{
			Fail:        agenthooks.FailOpen,
			Unsupported: agenthooks.Degrade,
			AskFallback: agenthooks.FallbackNoDecision,
		}),
	)
	r.OnSessionStart(makeSessionStartHandler(b))
	r.OnPromptSubmitted(makePromptSubmittedHandler(b))
	r.OnToolPre(makeToolPreHandler(b))
	toolDone := makeToolDoneHandler(b)
	r.OnToolPost(toolDone)
	r.OnToolError(toolDone)
	r.OnCompactPre(makeCompactPreHandler(b))
	r.OnStop(makeStopHandler(b))
	return r
}

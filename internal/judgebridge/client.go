package judgebridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	authhttp "github.com/bsv-blockchain/go-sdk/auth/clients/authhttp"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/lattice"
)

// DefaultJudgeURL is the default loopback endpoint for a co-located nektar Robot Judge daemon.
const DefaultJudgeURL = "http://127.0.0.1:18420"

// Config configures the optional Nektar Robot Judge HTTP/BRC-104 bridge.
type Config struct {
	BaseURL               string
	AutoDiscoverCandidate string
	BearerToken           string
	Wallet                sdkwallet.Interface
	KeyRing               *lattice.KeyRing
	RequirePolicyGate     bool
	PolicyShard           string
	Network               string
	Timeout               time.Duration
}

// HealthStatus summarizes connectivity to a co-located or remote nektar Robot Judge.
type HealthStatus struct {
	Configured  bool   `json:"configured"`
	Connected   bool   `json:"connected"`
	BaseURL     string `json:"baseUrl"`
	Version     string `json:"version,omitempty"`
	IdentityPub string `json:"identityPub,omitempty"`
	Network     string `json:"network,omitempty"`
	PolicyGate  bool   `json:"policyGate"`
	PolicyShard string `json:"policyShard,omitempty"`
	Error       string `json:"error,omitempty"`
}

// SyncFactsRequest submits typed Mangle ground atoms extracted from a Markdown document into a nektar Law Book.
type SyncFactsRequest struct {
	Shard      string                    `json:"shard"`
	Domain     string                    `json:"domain,omitempty"`
	Tier       int                       `json:"tier,omitempty"`
	Path       string                    `json:"path,omitempty"`
	Atoms      []string                  `json:"atoms,omitempty"`
	Assertions []core.CanonicalAssertion `json:"assertions,omitempty"`
	Annotation string                    `json:"annotation,omitempty"`
	Anchor     bool                      `json:"anchor,omitempty"`
}

// SyncRulesRequest submits stratified Mangle Horn clauses (e.g. compiled from ::RULE / ::EXCLUDE / ::BOUNDARY) into a nektar Law Book.
type SyncRulesRequest struct {
	Shard  string   `json:"shard"`
	Domain string   `json:"domain,omitempty"`
	Tier   int      `json:"tier,omitempty"`
	Path   string   `json:"path,omitempty"`
	Rules  []string `json:"rules,omitempty"`
	Anchor bool     `json:"anchor,omitempty"`
}

// SyncPolicyRequest merges L0 PolicyDAG clauses (e.g. compiled from ::BOUNDARY) into nektar's active PolicyDAG.
type SyncPolicyRequest struct {
	Name  string   `json:"name,omitempty"`
	Merge bool     `json:"merge"`
	Rules []string `json:"rules"`
}

// SyncVerifiedILangRequest sends raw Working Brain iLang/Markdown text + OwnerPubHex to the Robot Judge's
// zero-trust POST /v1/lawbook/{shard}/sync-ilang endpoint so the Judge itself verifies BRC-100 ECDSA signatures
// on every L0 ::BOUNDARY / ::EXCLUDE / ::RULE block (Trap 3 — never pre-verified over HTTP).
type SyncVerifiedILangRequest struct {
	Shard       string `json:"shard"`
	Space       string `json:"space"`
	Domain      string `json:"domain,omitempty"`
	Tier        int    `json:"tier,omitempty"`
	Path        string `json:"path,omitempty"`
	OwnerPubHex string `json:"ownerPubHex"`
	RawMarkdown string `json:"rawMarkdown"`
	Anchor      bool   `json:"anchor,omitempty"`
}

// SyncFactsResult reports the nektar Law Book commit summary.
type SyncFactsResult struct {
	Shard                string   `json:"shard"`
	Seq                  int64    `json:"seq"`
	Path                 string   `json:"path,omitempty"`
	Tier                 int      `json:"tier"`
	Epoch                uint64   `json:"epoch"`
	ABoxRoot             string   `json:"aboxRoot,omitempty"`
	RulesRoot            string   `json:"rulesRoot,omitempty"`
	PolicyRoot           string   `json:"policyRoot,omitempty"`
	AnchorTxID           string   `json:"anchorTxid,omitempty"`
	AssertionsSynced     int      `json:"assertionsSynced,omitempty"`
	RulesSynced          int      `json:"rulesSynced,omitempty"`
	PoliciesSynced       int      `json:"policiesSynced,omitempty"`
	ILangSourceSHA256    string   `json:"ilangSourceSha256,omitempty"`
	ILangCompilerVersion string   `json:"ilangCompilerVersion,omitempty"`
	ILangCompiledMGSHA   string   `json:"ilangCompiledMgSha256,omitempty"`
	Warnings             []string `json:"warnings,omitempty"`
}

// AdjudicateRequest mirrors nektar's POST /v1/adjudicate contract.
type AdjudicateRequest struct {
	Shard                string            `json:"shard"`
	QueryAtom            string            `json:"queryAtom"`
	ProhibitionQueryAtom string            `json:"prohibitionQueryAtom,omitempty"`
	QueryFacts           []string          `json:"queryFacts,omitempty"`
	ContextAttrs         map[string]string `json:"contextAttrs,omitempty"`
	ILangJudgeBlock      string            `json:"ilangJudgeBlock,omitempty"`
	KeyRing              *lattice.KeyRing  `json:"keyRing,omitempty"`
}

// AttachILangTightenAttrs attaches the verified canonical ::JUDGE{v5.0} block extracted from mdBytes
// (or a synthesized M8 abort block if mdBytes contained a forged M: header!) so nektar's Robot Judge
// recomputes EvalFV5Fixed with server-side action-dimension clamping (Trap 1: zero bare ContextAttrs["ilang_mode"]).
func AttachILangTightenAttrs(req *AdjudicateRequest, mdBytes []byte) {
	if req == nil || len(mdBytes) == 0 {
		return
	}
	ex := ExtractFrontmatterFacts(mdBytes)
	if ex.ILangJudgeBlock == "" {
		return
	}
	req.ILangJudgeBlock = ex.ILangJudgeBlock
}

// AdjudicateResponse captures the deterministic Robot Judge verdict (PROVEN | DENIED | UNPROVABLE).
type AdjudicateResponse struct {
	Verdict        string                    `json:"verdict"`
	ReceiptToken   string                    `json:"receiptToken,omitempty"`
	ProofToken     string                    `json:"proofToken,omitempty"`
	VerifyURL      string                    `json:"verifyUrl,omitempty"`
	Reason         string                    `json:"reason,omitempty"`
	DenialSource   string                    `json:"denialSource,omitempty"`
	DiagnosticHint string                    `json:"diagnosticHint,omitempty"`
	EscalationID   string                    `json:"escalationId,omitempty"`
	TruthNote      string                    `json:"truthNote,omitempty"`
	Failure        *core.FailurePresentation `json:"failure,omitempty"`
}

func (c *Client) snapshotTransport() (baseURL, bearer string, authCli *authhttp.AuthFetch, hc *http.Client, polShard string, gate bool) {
	if c == nil {
		return "", "", nil, nil, "", false
	}
	baseURL = c.resolveActiveBaseURL()
	c.mu.RLock()
	bearer = c.bearerToken
	authCli = c.authClient
	hc = c.httpClient
	polShard = c.policyShard
	gate = c.requirePolicyGate
	c.mu.RUnlock()
	return baseURL, bearer, authCli, hc, polShard, gate
}

// Client speaks BRC-104 authenticated HTTP to an optional nektar Robot Judge sidecar.
type Client struct {
	mu                    sync.RWMutex
	baseURL               string
	autoDiscoverCandidate string
	lastAutoProbe         time.Time
	network               string
	timeout               time.Duration
	bearerToken           string
	wallet                sdkwallet.Interface
	keyRing               *lattice.KeyRing
	requirePolicyGate     bool
	policyShard           string
	httpClient            *http.Client
	authClient            *authhttp.AuthFetch
}

// New creates a Judge bridge Client. When cfg.BaseURL is empty, Client operates in standalone mode
// (or hot-pairs on loopback when AutoDiscoverCandidate is provided).
func New(cfg Config) *Client {
	rawBase := strings.TrimSpace(cfg.BaseURL)
	if strings.EqualFold(rawBase, "off") || strings.EqualFold(rawBase, "none") {
		rawBase = ""
	}
	base := strings.TrimRight(rawBase, "/")
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	polShard := strings.TrimSpace(cfg.PolicyShard)
	if polShard == "" {
		polShard = "governance"
	}
	hc := core.SafeHTTPClientForNetwork(cfg.Network, timeout)
	if base != "" {
		if u, err := url.Parse(base); err == nil {
			h := strings.ToLower(u.Hostname())
			if h == "127.0.0.1" || h == "localhost" || h == "::1" {
				// Allow explicit loopback Judge sidecar without tripping external SSRF guards.
				hc = &http.Client{Timeout: timeout}
			}
		}
	}
	tok := strings.TrimSpace(cfg.BearerToken)
	if tok == "" && base != "" {
		tok = discoverLocalJudgeHTTPToken(base, cfg.Network)
	}
	c := &Client{
		baseURL:               base,
		autoDiscoverCandidate: strings.TrimRight(strings.TrimSpace(cfg.AutoDiscoverCandidate), "/"),
		network:               strings.ToLower(strings.TrimSpace(cfg.Network)),
		timeout:               timeout,
		bearerToken:           tok,
		wallet:                cfg.Wallet,
		keyRing:               cfg.KeyRing,
		requirePolicyGate:     cfg.RequirePolicyGate,
		policyShard:           polShard,
		httpClient:            hc,
	}
	if cfg.Wallet != nil && base != "" {
		c.authClient = authhttp.New(cfg.Wallet, authhttp.WithHttpClient(hc))
	}
	if base == "" && c.autoDiscoverCandidate != "" {
		_ = c.resolveActiveBaseURL()
	}
	return c
}

func (c *Client) Configured() bool { return c != nil && c.resolveActiveBaseURL() != "" }
func (c *Client) BaseURL() string {
	if c == nil {
		return ""
	}
	return c.resolveActiveBaseURL()
}
func (c *Client) PolicyGateEnabled() bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.requirePolicyGate
}

func (c *Client) PolicyShard() string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.policyShard
}

// SetPolicyGate updates the fail-closed Robot Judge gate state and optional policy shard at runtime.
func (c *Client) SetPolicyGate(enabled bool, policyShard string) (bool, string) {
	if c == nil {
		return false, ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requirePolicyGate = enabled
	if sh := strings.TrimSpace(policyShard); sh != "" {
		c.policyShard = sh
	}
	return c.requirePolicyGate, c.policyShard
}

// Health probes the configured nektar Robot Judge endpoint without failing normal standalone workflows.
func (c *Client) Health(ctx context.Context) HealthStatus {
	base := c.resolveActiveBaseURL()
	if c == nil || base == "" {
		return HealthStatus{Configured: false, Connected: false}
	}
	c.mu.RLock()
	gate := c.requirePolicyGate
	shard := c.policyShard
	hc := c.httpClient
	c.mu.RUnlock()
	st := HealthStatus{
		Configured:  true,
		BaseURL:     base,
		PolicyGate:  gate,
		PolicyShard: shard,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/health", nil)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	resp, err := hc.Do(req)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		st.Error = fmt.Sprintf("judge health HTTP %d", resp.StatusCode)
		return st
	}
	var payload struct {
		OK          bool   `json:"ok"`
		Version     string `json:"version"`
		IdentityPub string `json:"identityPub"`
		Network     string `json:"network"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&payload); err != nil {
		st.Error = err.Error()
		return st
	}
	st.Connected = true
	st.Version = payload.Version
	st.IdentityPub = payload.IdentityPub
	st.Network = payload.Network
	return st
}

// HeaderNoCompanionForward breaks verification loops when nektar (:18420) and nektar-memory (:18422)
// forward unknown receipt tokens to one another over loopback HTTP.
const HeaderNoCompanionForward = "X-Nektar-No-Companion-Forward"

func (c *Client) doJSON(ctx context.Context, method, path string, body any, out any) error {
	return c.doJSONWithHeaders(ctx, method, path, body, nil, out)
}

func (c *Client) doJSONWithHeaders(ctx context.Context, method, path string, body any, extraHeaders map[string]string, out any) error {
	base := c.resolveActiveBaseURL()
	if c == nil || base == "" {
		return errors.New("judgebridge: nektar Immune System (:18420) URL is not configured")
	}
	var bodyBytes []byte
	if body != nil {
		var err error
		bodyBytes, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	fullURL := base + path

	c.mu.RLock()
	ac := c.authClient
	btok := c.bearerToken
	hc := c.httpClient
	c.mu.RUnlock()

	var (
		resp *http.Response
		err  error
	)
	if ac != nil && btok == "" {
		hdrs := map[string]string{"Content-Type": "application/json"}
		maps.Copy(hdrs, extraHeaders)
		resp, err = ac.Fetch(ctx, fullURL, &authhttp.SimplifiedFetchRequestOptions{
			Method:  method,
			Headers: hdrs,
			Body:    bodyBytes,
		})
	} else {
		var reader io.Reader
		if len(bodyBytes) > 0 {
			reader = bytes.NewReader(bodyBytes)
		}
		req, rErr := http.NewRequestWithContext(ctx, method, fullURL, reader)
		if rErr != nil {
			return rErr
		}
		req.Header.Set("Content-Type", "application/json")
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		if btok != "" {
			req.Header.Set("Authorization", "Bearer "+btok)
		}
		resp, err = hc.Do(req)
	}
	if err != nil {
		return fmt.Errorf("judgebridge: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("judgebridge: %s %s returned HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("judgebridge: decode response: %w", err)
		}
	}
	return nil
}

// SyncFacts commits typed ground atoms and/or CanonicalAssertions extracted from a Markdown file into nektar's Law Book.
func (c *Client) SyncFacts(ctx context.Context, req SyncFactsRequest) (*SyncFactsResult, error) {
	sh := strings.TrimSpace(req.Shard)
	if sh == "" {
		return nil, errors.New("judgebridge: target Law Book shard is required")
	}
	if len(req.Atoms) == 0 && len(req.Assertions) == 0 {
		return nil, errors.New("judgebridge: at least one ground atom or assertion is required")
	}
	req.Shard = sh
	var res SyncFactsResult
	if err := c.doJSON(ctx, http.MethodPost, "/v1/lawbook/"+url.PathEscape(sh)+"/facts", req, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// SyncRules commits stratified Mangle Horn clauses (e.g. compiled from iLang ::RULE / ::EXCLUDE) into nektar's Law Book.
func (c *Client) SyncRules(ctx context.Context, req SyncRulesRequest) (*SyncFactsResult, error) {
	sh := strings.TrimSpace(req.Shard)
	if sh == "" {
		return nil, errors.New("judgebridge: target Law Book shard is required")
	}
	if len(req.Rules) == 0 {
		return nil, errors.New("judgebridge: at least one Mangle rule is required")
	}
	req.Shard = sh
	var res SyncFactsResult
	if err := c.doJSON(ctx, http.MethodPost, "/v1/lawbook/"+url.PathEscape(sh)+"/rules", req, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// SyncVerifiedILang sends raw Working Brain iLang declarations + OwnerPubHex to nektar's
// POST /v1/lawbook/{shard}/sync-ilang so the Robot Judge verifies BRC-100 ECDSA signatures directly (Trap 3).
func (c *Client) SyncVerifiedILang(ctx context.Context, req SyncVerifiedILangRequest) (*SyncFactsResult, error) {
	sh := strings.TrimSpace(req.Shard)
	if sh == "" {
		return nil, errors.New("judgebridge: target Law Book shard is required")
	}
	if strings.TrimSpace(req.RawMarkdown) == "" {
		return nil, errors.New("judgebridge: rawMarkdown is required")
	}
	req.Shard = sh
	var res SyncFactsResult
	if err := c.doJSON(ctx, http.MethodPost, "/v1/lawbook/"+url.PathEscape(sh)+"/sync-ilang", req, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// Adjudicate submits a formal query atom to nektar's POST /v1/adjudicate endpoint.
func (c *Client) Adjudicate(ctx context.Context, req AdjudicateRequest) (*AdjudicateResponse, error) {
	if strings.TrimSpace(req.Shard) == "" {
		req.Shard = c.PolicyShard()
	}
	if req.KeyRing == nil && c.keyRing != nil {
		req.KeyRing = c.keyRing
	}
	var res AdjudicateResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/adjudicate", req, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// CheckPolicyGate enforces an optional fail-closed Robot Judge gate for high-sensitivity
// memory operations (e.g., "unseal", "export", "write").
// When RequirePolicyGate is false, returns (nil, nil) immediately.
// When RequirePolicyGate is true, proceeds ONLY when nektar returns verdict == "PROVEN".
func (c *Client) CheckPolicyGate(ctx context.Context, op, actor, space, target string) (*AdjudicateResponse, error) {
	if c == nil {
		return nil, nil
	}
	base, _, _, _, polShard, gateEnabled := c.snapshotTransport()
	if !gateEnabled {
		return nil, nil
	}
	if base == "" {
		return nil, errors.New("judgebridge: policy gate enabled but nektar Judge URL is not configured (fail-closed)")
	}
	cleanOp := sanitizeAtomIdent(op)
	pred := "allow_" + cleanOp
	qAtom := fmt.Sprintf("%s(%q, %q, %q)", pred, actor, space, target)
	forbidAtom := fmt.Sprintf("forbid_memory_op(%q, %q, %q, %q)", cleanOp, actor, space, target)
	res, err := c.Adjudicate(ctx, AdjudicateRequest{
		Shard:                polShard,
		QueryAtom:            qAtom,
		ProhibitionQueryAtom: forbidAtom,
		QueryFacts: []string{
			fmt.Sprintf("req_memory_op(%q, %q, %q, %q)", cleanOp, actor, space, target),
		},
		ContextAttrs: map[string]string{
			"memory_op":     op,
			"memory_actor":  actor,
			"memory_space":  space,
			"memory_target": target,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("judgebridge: policy gate %s failed closed: %w", op, err)
	}
	if !strings.EqualFold(strings.TrimSpace(res.Verdict), "PROVEN") {
		return res, fmt.Errorf("judgebridge: policy gate %s rejected with verdict %q (%s)", op, res.Verdict, res.Reason)
	}
	return res, nil
}

// VerifyRemote asks a connected nektar Robot Judge to verify a nektarr1.* token or full Datalog receipt.
func (c *Client) VerifyRemote(ctx context.Context, token string) (map[string]any, error) {
	tok := strings.TrimSpace(token)
	var out map[string]any
	hdrs := map[string]string{HeaderNoCompanionForward: "1"}
	if err := c.doJSONWithHeaders(ctx, http.MethodGet, "/v1/verify/"+url.PathEscape(tok), nil, hdrs, &out); err != nil {
		return nil, err
	}
	// If GET /v1/verify/{token} reports insufficient clearance for a classified Tier-25/Tier-80
	// receipt and an owner bearer token is available, upgrade to authenticated POST /v1/tools/verify.
	_, bearer, _, _, _, _ := c.snapshotTransport()
	if okVal, _ := out["ok"].(bool); !okVal && bearer != "" {
		reason, _ := out["reason"].(string)
		if strings.Contains(strings.ToLower(reason), "clearance") {
			var authOut map[string]any
			if err := c.doJSONWithHeaders(ctx, http.MethodPost, "/v1/tools/verify", map[string]any{"token": tok}, hdrs, &authOut); err == nil && authOut != nil {
				return authOut, nil
			}
		}
	}
	return out, nil
}

// StepAutomaton invokes nektar's opt-in L1 Rúnar NektarAutomaton step endpoint (POST /v1/automaton/step)
// when an operator binds handoff/CURRENT.md milestones to a funded on-chain DFA covenant.
func (c *Client) StepAutomaton(ctx context.Context, automatonID, symbol, commitHash string) (string, error) {
	base, _, _, _, polShard, _ := c.snapshotTransport()
	if c == nil || base == "" {
		return "", errors.New("judgebridge: nektar Judge URL not configured")
	}
	cleanSym := strings.TrimSpace(symbol)
	if !strings.HasPrefix(cleanSym, "PROVEN:") && !strings.HasPrefix(cleanSym, "DENIED:") {
		cleanSym = "PROVEN:" + cleanSym
	}
	var res struct {
		TxID  string `json:"txid"`
		Steps []struct {
			TxID string `json:"txid"`
		} `json:"steps"`
	}
	body := map[string]any{
		"id":         strings.TrimSpace(automatonID),
		"symbol":     cleanSym,
		"shard":      polShard,
		"commitHash": strings.TrimSpace(commitHash),
	}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/automaton/step", body, &res); err != nil {
		return "", err
	}
	if res.TxID != "" {
		return res.TxID, nil
	}
	if len(res.Steps) > 0 {
		return res.Steps[len(res.Steps)-1].TxID, nil
	}
	return "", nil
}

// DoorAdjudicateRequest carries raw, zero-trusted-boolean evidence to the Robot Judge's
// POST /v1/doors/adjudicate gate (Fix #1 + Fix #2). The Judge recomputes `Top || IsTopDoorKind`,
// `NextNamesDoor`, `DoorScopeSatisfied`, ECDSA signature validity against its pinned Owner key,
// and the monotonic `handoff_seq` floor server-side.
type DoorAdjudicateRequest struct {
	Shard             string   `json:"shard,omitempty"`
	Space             string   `json:"space"`
	Vault             string   `json:"vault"`
	CallerPubHex      string   `json:"callerPubHex"`
	OwnerPubHex       string   `json:"ownerPubHex,omitempty"` // Pinned on first operator-authenticated bootstrap; never overrides pinned key!
	DoorName          string   `json:"doorName"`
	DoorTarget        string   `json:"doorTarget,omitempty"`
	DoorKind          string   `json:"doorKind"`
	DoorScope         []string `json:"doorScope,omitempty"`
	GrantMode         string   `json:"grantMode,omitempty"`
	Top               bool     `json:"top,omitempty"`
	RequestedScope    []string `json:"requestedScope,omitempty"`
	RawProgressBlock  string   `json:"rawProgressBlock"`
	RevocationSMTRoot string   `json:"revocationSmtRoot"`
	ApprovalTicket    string   `json:"approvalTicket,omitempty"`
	EscalationID      string   `json:"escalationId,omitempty"`
}

// DoorAdjudicateResponse reports the Robot Judge's formal door verdict (`PROVEN` | `DENIED` | `ESCALATED_PENDING_APPROVAL`).
type DoorAdjudicateResponse struct {
	Verdict        string                    `json:"verdict"` // PROVEN | DENIED | ESCALATED_PENDING_APPROVAL
	Status         string                    `json:"status,omitempty"`
	Code           string                    `json:"code,omitempty"`
	ReceiptToken   string                    `json:"receiptToken,omitempty"`
	VerifyURL      string                    `json:"verifyUrl,omitempty"`
	Reason         string                    `json:"reason,omitempty"`
	EscalationID   string                    `json:"escalationId,omitempty"`
	EscalationKind string                    `json:"escalationKind,omitempty"`
	ExpiresAt      int64                     `json:"expiresAt,omitempty"`
	ApprovalTicket string                    `json:"approvalTicket,omitempty"`
	HandoffSeq     uint64                    `json:"handoffSeq,omitempty"`
	Failure        *core.FailurePresentation `json:"failure,omitempty"`
}

// AdjudicateDoorUnlock calls POST /v1/doors/adjudicate on the Robot Judge (fail-closed on network/HTTP error;
// decodes structured `DENIED` 403 and `ESCALATED_PENDING_APPROVAL` 202 payloads cleanly).
func (c *Client) AdjudicateDoorUnlock(ctx context.Context, req DoorAdjudicateRequest) (*DoorAdjudicateResponse, error) {
	base, bearer, authCli, hc, polShard, _ := c.snapshotTransport()
	if c == nil || base == "" {
		return nil, errors.New("judgebridge: nektar Immune System (:18420) URL is not configured — door unlock requires active Immune System (fail-closed)")
	}
	if strings.TrimSpace(req.Shard) == "" {
		req.Shard = polShard
	}
	bodyBytes, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	fullURL := base + "/v1/doors/adjudicate"
	var resp *http.Response
	if authCli != nil && bearer == "" {
		resp, err = authCli.Fetch(ctx, fullURL, &authhttp.SimplifiedFetchRequestOptions{
			Method:  http.MethodPost,
			Headers: map[string]string{"Content-Type": "application/json"},
			Body:    bodyBytes,
		})
	} else {
		httpReq, rErr := http.NewRequestWithContext(ctx, http.MethodPost, fullURL, bytes.NewReader(bodyBytes))
		if rErr != nil {
			return nil, rErr
		}
		httpReq.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			httpReq.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err = hc.Do(httpReq)
	}
	if err != nil {
		return nil, fmt.Errorf("judgebridge: POST /v1/doors/adjudicate unreachable (fail-closed): %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	var out DoorAdjudicateResponse
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return &out, nil
	case http.StatusAccepted:
		if out.Verdict == "" {
			out.Verdict = "ESCALATED_PENDING_APPROVAL"
		}
		return &out, nil
	default:
		if out.Verdict == "" {
			out.Verdict = "DENIED"
		}
		msg := strings.TrimSpace(out.Reason)
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
		}
		return &out, fmt.Errorf("judgebridge: door unlock %s (HTTP %d): %s", out.Verdict, resp.StatusCode, msg)
	}
}

// AdvanceDoorHandoffSeq monotonically ratchets the Robot Judge's anti-replay `handoff_seq` floor
// (and pins `ownerPubHex` on operator-authenticated calls when not yet pinned).
func (c *Client) AdvanceDoorHandoffSeq(ctx context.Context, space string, minSeq uint64, ownerPubHex string) error {
	base, _, _, _, _, _ := c.snapshotTransport()
	if c == nil || base == "" {
		return nil
	}
	return c.doJSON(ctx, http.MethodPost, "/v1/doors/handoff-seq/advance", map[string]any{
		"space":       strings.ToLower(strings.TrimSpace(space)),
		"minSeq":      minSeq,
		"ownerPubHex": strings.ToLower(strings.TrimSpace(ownerPubHex)),
	}, nil)
}

func discoverLocalJudgeHTTPToken(baseURL, network string) string {
	u, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}
	h := strings.ToLower(u.Hostname())
	if h != "127.0.0.1" && h != "localhost" && h != "::1" {
		return ""
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	cleanBase := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	var dir string
	switch u.Port() {
	case "18420":
		if network == "memory" {
			return ""
		}
		dir = filepath.Join(home, ".nektar", "main")
	case "18430":
		if network == "memory" {
			return ""
		}
		dir = filepath.Join(home, ".nektar", "test")
	default:
		// Support custom loopback `--listen` ports when `daemon.json` explicitly matches baseURL.
		for _, sub := range []string{"main", "test"} {
			cand := filepath.Join(home, ".nektar", sub)
			raw, rErr := os.ReadFile(filepath.Join(cand, "daemon.json")) //nolint:gosec // standard loopback daemon descriptor
			if rErr != nil {
				continue
			}
			var d struct {
				URL string `json:"url"`
			}
			if json.Unmarshal(raw, &d) == nil && strings.EqualFold(strings.TrimRight(strings.TrimSpace(d.URL), "/"), cleanBase) {
				dir = cand
				break
			}
		}
	}
	if dir == "" {
		return ""
	}
	for _, fname := range []string{"operator-token", "http-token"} {
		if raw, err := os.ReadFile(filepath.Join(dir, fname)); err == nil { //nolint:gosec // standard loopback nektar daemon token path
			if tok := strings.TrimSpace(string(raw)); tok != "" {
				return tok
			}
		}
	}
	return ""
}

func sanitizeAtomIdent(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "action"
	}
	return b.String()
}

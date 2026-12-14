package judgebridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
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
	BaseURL          string
	BearerToken      string
	Wallet           sdkwallet.Interface
	KeyRing          *lattice.KeyRing
	RequirePolicyGate bool
	PolicyShard      string
	Network          string
	Timeout          time.Duration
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

// SyncFactsResult reports the nektar Law Book commit summary.
type SyncFactsResult struct {
	Shard      string `json:"shard"`
	Seq        int64  `json:"seq"`
	Path       string `json:"path,omitempty"`
	Tier       int    `json:"tier"`
	Epoch      uint64 `json:"epoch"`
	ABoxRoot   string `json:"aboxRoot,omitempty"`
	RulesRoot  string `json:"rulesRoot,omitempty"`
	AnchorTxID string `json:"anchorTxid,omitempty"`
}

// AdjudicateRequest mirrors nektar's POST /v1/adjudicate contract.
type AdjudicateRequest struct {
	Shard                string            `json:"shard"`
	QueryAtom            string            `json:"queryAtom"`
	ProhibitionQueryAtom string            `json:"prohibitionQueryAtom,omitempty"`
	ContextAttrs         map[string]string `json:"contextAttrs,omitempty"`
	KeyRing              *lattice.KeyRing  `json:"keyRing,omitempty"`
}

// AttachILangTightenAttrs injects deterministic f_v5 mode metadata extracted from mdBytes as
// untrusted tighten-only ContextAttrs (never loosening a Mangle or PolicyDAG rule).
func AttachILangTightenAttrs(req *AdjudicateRequest, mdBytes []byte) {
	if req == nil || len(mdBytes) == 0 {
		return
	}
	ex := ExtractFrontmatterFacts(mdBytes)
	if ex.ILangMode == "" {
		return
	}
	if req.ContextAttrs == nil {
		req.ContextAttrs = make(map[string]string, 2)
	}
	req.ContextAttrs["ilang_mode"] = ex.ILangMode
	if ex.ILangRestrictive {
		req.ContextAttrs["ilang_restrictive"] = "true"
	} else {
		req.ContextAttrs["ilang_restrictive"] = "false"
	}
}

// AdjudicateResponse captures the deterministic Robot Judge verdict (PROVEN | DENIED | UNPROVABLE).
type AdjudicateResponse struct {
	Verdict      string `json:"verdict"`
	ReceiptToken string `json:"receiptToken,omitempty"`
	ProofToken   string `json:"proofToken,omitempty"`
	VerifyURL    string `json:"verifyUrl,omitempty"`
	Reason       string `json:"reason,omitempty"`
	TruthNote    string `json:"truthNote,omitempty"`
}

// Client speaks BRC-104 authenticated HTTP to an optional nektar Robot Judge sidecar.
type Client struct {
	baseURL           string
	bearerToken       string
	wallet            sdkwallet.Interface
	keyRing           *lattice.KeyRing
	requirePolicyGate bool
	policyShard       string
	httpClient        *http.Client
	authClient        *authhttp.AuthFetch
}

// New creates a Judge bridge Client. When cfg.BaseURL is empty, Client operates in unconfigured/standalone mode.
func New(cfg Config) *Client {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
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
	c := &Client{
		baseURL:           base,
		bearerToken:       strings.TrimSpace(cfg.BearerToken),
		wallet:            cfg.Wallet,
		keyRing:           cfg.KeyRing,
		requirePolicyGate: cfg.RequirePolicyGate,
		policyShard:       polShard,
		httpClient:        hc,
	}
	if cfg.Wallet != nil && base != "" {
		c.authClient = authhttp.New(cfg.Wallet, authhttp.WithHttpClient(hc))
	}
	return c
}

func (c *Client) Configured() bool { return c != nil && c.baseURL != "" }
func (c *Client) BaseURL() string  { if c == nil { return "" }; return c.baseURL }
func (c *Client) PolicyGateEnabled() bool {
	return c != nil && c.requirePolicyGate
}

// Health probes the configured nektar Robot Judge endpoint without failing normal standalone workflows.
func (c *Client) Health(ctx context.Context) HealthStatus {
	if c == nil || c.baseURL == "" {
		return HealthStatus{Configured: false, Connected: false}
	}
	st := HealthStatus{
		Configured:  true,
		BaseURL:     c.baseURL,
		PolicyGate:  c.requirePolicyGate,
		PolicyShard: c.policyShard,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/health", nil)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	resp, err := c.httpClient.Do(req)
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

func (c *Client) doJSON(ctx context.Context, method, path string, body any, out any) error {
	if c == nil || c.baseURL == "" {
		return errors.New("judgebridge: nektar Robot Judge URL is not configured")
	}
	var bodyBytes []byte
	if body != nil {
		var err error
		bodyBytes, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	fullURL := c.baseURL + path

	var (
		resp *http.Response
		err  error
	)
	if c.authClient != nil && c.bearerToken == "" {
		resp, err = c.authClient.Fetch(ctx, fullURL, &authhttp.SimplifiedFetchRequestOptions{
			Method:  method,
			Headers: map[string]string{"Content-Type": "application/json"},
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
		if c.bearerToken != "" {
			req.Header.Set("Authorization", "Bearer "+c.bearerToken)
		}
		resp, err = c.httpClient.Do(req)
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

// SyncFacts commits typed ground atoms extracted from a Markdown file into nektar's Law Book.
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

// Adjudicate submits a formal query atom to nektar's POST /v1/adjudicate endpoint.
func (c *Client) Adjudicate(ctx context.Context, req AdjudicateRequest) (*AdjudicateResponse, error) {
	if strings.TrimSpace(req.Shard) == "" {
		req.Shard = c.policyShard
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
	if c == nil || !c.requirePolicyGate {
		return nil, nil
	}
	if c.baseURL == "" {
		return nil, errors.New("judgebridge: policy gate enabled but nektar Judge URL is not configured (fail-closed)")
	}
	pred := "allow_" + sanitizeAtomIdent(op)
	qAtom := fmt.Sprintf("%s(%q, %q, %q)", pred, actor, space, target)
	res, err := c.Adjudicate(ctx, AdjudicateRequest{
		Shard:     c.policyShard,
		QueryAtom: qAtom,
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
	var out map[string]any
	if err := c.doJSON(ctx, http.MethodGet, "/v1/verify/"+url.PathEscape(strings.TrimSpace(token)), nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// StepAutomaton invokes nektar's opt-in L1 Rúnar NektarAutomaton step endpoint (POST /v1/automaton/step)
// when an operator binds handoff/CURRENT.md milestones to a funded on-chain DFA covenant.
func (c *Client) StepAutomaton(ctx context.Context, automatonID, symbol, commitHash string) (string, error) {
	if c == nil || c.baseURL == "" {
		return "", errors.New("judgebridge: nektar Judge URL not configured")
	}
	var res struct {
		TxID  string `json:"txid"`
		Steps []struct {
			TxID string `json:"txid"`
		} `json:"steps"`
	}
	body := map[string]any{
		"id":         strings.TrimSpace(automatonID),
		"symbol":     strings.TrimSpace(symbol),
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

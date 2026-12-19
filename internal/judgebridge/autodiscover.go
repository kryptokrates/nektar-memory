package judgebridge

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	authhttp "github.com/bsv-blockchain/go-sdk/auth/clients/authhttp"
)

const (
	autoDiscoverProbeTimeout = 120 * time.Millisecond
	autoDiscoverRetryTTL     = 4 * time.Second
)

// DefaultJudgeURLForNetwork returns the standard local loopback URL for the nektar Robot Judge.
func DefaultJudgeURLForNetwork(network string) string {
	if strings.EqualFold(strings.TrimSpace(network), "testnet") {
		return "http://127.0.0.1:18430"
	}
	return DefaultJudgeURL
}

func isTempDataDir(dir string) bool {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return false
	}
	absDir, err := filepath.Abs(trimmed)
	if err != nil {
		return false
	}
	absTmp, err := filepath.Abs(os.TempDir())
	if err != nil {
		return false
	}
	absDirLower := strings.ToLower(filepath.Clean(absDir))
	absTmpLower := strings.ToLower(filepath.Clean(absTmp))
	return absDirLower == absTmpLower || strings.HasPrefix(absDirLower, absTmpLower+string(os.PathSeparator))
}

// AutoDiscoverCandidateFor returns the loopback Judge URL candidate when automatic
// sidecar pairing is appropriate (real non-ephemeral mainnet/testnet profile without explicit override).
func AutoDiscoverCandidateFor(explicitURL, network, dataDir string, inMemory bool) string {
	raw := strings.TrimSpace(explicitURL)
	if strings.EqualFold(raw, "off") || strings.EqualFold(raw, "none") {
		return ""
	}
	if raw != "" {
		return ""
	}
	netNorm := strings.ToLower(strings.TrimSpace(network))
	if inMemory || netNorm == "memory" {
		return ""
	}
	if os.Getenv("NEKTAR_NO_JUDGE_AUTODISCOVER") == "1" || os.Getenv("NEKTAR_ISOLATED_DAEMON") == "1" {
		return ""
	}
	if isTempDataDir(dataDir) {
		return ""
	}
	return DefaultJudgeURLForNetwork(netNorm)
}

func probeHealthyLoopbackJudge(candidate string) bool {
	cand := strings.TrimRight(strings.TrimSpace(candidate), "/")
	if cand == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), autoDiscoverProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cand+"/v1/health", nil)
	if err != nil {
		return false
	}
	hc := &http.Client{Timeout: autoDiscoverProbeTimeout}
	resp, err := hc.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var payload struct {
		OK bool `json:"ok"`
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 32<<10)).Decode(&payload) == nil && payload.OK
}

// resolveActiveBaseURL returns the configured Judge URL, lazily hot-pairing with a co-located
// loopback nektar Judge if AutoDiscoverCandidate is enabled and becomes reachable.
func (c *Client) resolveActiveBaseURL() string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	cur := c.baseURL
	cand := c.autoDiscoverCandidate
	last := c.lastAutoProbe
	c.mu.RUnlock()
	if cur != "" || cand == "" {
		return cur
	}
	if !last.IsZero() && time.Since(last) < autoDiscoverRetryTTL {
		return ""
	}

	now := time.Now()
	ok := probeHealthyLoopbackJudge(cand)

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.baseURL != "" {
		return c.baseURL
	}
	c.lastAutoProbe = now
	if !ok {
		return ""
	}
	c.baseURL = strings.TrimRight(cand, "/")
	if c.bearerToken == "" && c.network != "memory" {
		c.bearerToken = discoverLocalJudgeHTTPToken(c.baseURL)
	}
	c.httpClient = &http.Client{Timeout: c.timeout}
	if c.wallet != nil {
		c.authClient = authhttp.New(c.wallet, authhttp.WithHttpClient(c.httpClient))
	}
	return c.baseURL
}

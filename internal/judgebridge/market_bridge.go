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
	"strconv"
	"strings"
)

// CallMarket forwards a 9-tool `handoff` `market_*` action to the co-located `nektar` daemon's
// `/v1/market/*` endpoints, tagging `X-Nektar-MCP-Client` so `SpendGuard` enforces autonomous caps.
func (c *Client) CallMarket(ctx context.Context, clientID, subAction string, body map[string]any) (any, error) {
	base, bearer, _, hc, _, _ := c.snapshotTransport()
	if c == nil || base == "" {
		return nil, errors.New("market requires the local Nektar engine (`nektar up`) on 127.0.0.1:18420")
	}
	method, relPath, sendBody, err := resolveMarketRoute(subAction, body)
	if err != nil {
		return nil, err
	}
	var reader io.Reader
	if sendBody != nil {
		raw, mErr := json.Marshal(sendBody)
		if mErr != nil {
			return nil, mErr
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(base, "/")+relPath, reader) //nolint:gosec // G704: loopback daemon URL verified in snapshotTransport
	if err != nil {
		return nil, err
	}
	if sendBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if cid := strings.TrimSpace(clientID); cid != "" {
		req.Header.Set("X-Nektar-MCP-Client", cid)
	}
	resp, err := hc.Do(req) //nolint:gosec // G704: loopback daemon URL verified above
	if err != nil {
		return nil, fmt.Errorf("market %s failed contacting local Nektar daemon: %w", subAction, err)
	}
	defer func() { _ = resp.Body.Close() }()
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var out map[string]any
	_ = json.Unmarshal(rawResp, &out)
	if resp.StatusCode >= 300 {
		if msg, ok := out["error"].(string); ok && msg != "" {
			return nil, errors.New(msg)
		}
		return nil, fmt.Errorf("market %s HTTP %d: %s", subAction, resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}
	if out == nil {
		return map[string]any{"ok": true}, nil
	}
	return out, nil
}

func resolveMarketRoute(subAction string, body map[string]any) (method, relPath string, sendBody map[string]any, err error) {
	strVal := func(k string) string {
		v, _ := body[k].(string)
		return strings.TrimSpace(v)
	}
	switch strings.ToLower(strings.TrimSpace(subAction)) {
	case "overview", "list":
		q := url.Values{}
		if sp := strVal("space"); sp != "" {
			q.Set("space", sp)
		}
		return http.MethodGet, withQuery("/v1/market/overview", q), nil, nil
	case "discover":
		q := url.Values{}
		if sp := strVal("space"); sp != "" {
			q.Set("space", sp)
		}
		if s := strVal("query"); s != "" {
			q.Set("q", s)
		}
		return http.MethodGet, withQuery("/v1/market/discover", q), nil, nil
	case "publish":
		return http.MethodPost, "/v1/market/publish", body, nil
	case "retract":
		return http.MethodPost, "/v1/market/retract", body, nil
	case "buy":
		return http.MethodPost, "/v1/market/buy", body, nil
	case "bounty":
		return http.MethodPost, "/v1/market/bounty", body, nil
	case "reclaim":
		return http.MethodPost, "/v1/market/reclaim", body, nil
	case "policy":
		op := strings.ToLower(strVal("op"))
		switch op {
		case "", "show", "get":
			return http.MethodGet, "/v1/market/policy", nil, nil
		case "export":
			return http.MethodGet, "/v1/market/policy/export", nil, nil
		case "evaluate", "check":
			return http.MethodPost, "/v1/market/policy/evaluate", body, nil
		case "import":
			return http.MethodPost, "/v1/market/policy/import", body, nil
		case "preset", "set":
			return http.MethodPost, "/v1/market/policy", body, nil
		default:
			return "", "", nil, fmt.Errorf("unknown market policy op %q (want show|evaluate|export|import|preset)", op)
		}
	case "history":
		q := url.Values{}
		if sp := strVal("space"); sp != "" {
			q.Set("space", sp)
		}
		if lim, ok := body["limit"].(int); ok && lim > 0 {
			q.Set("limit", strconv.Itoa(lim))
		}
		return http.MethodGet, withQuery("/v1/market/history", q), nil, nil
	default:
		return "", "", nil, fmt.Errorf("unknown market action %q", subAction)
	}
}

func withQuery(path string, q url.Values) string {
	if len(q) == 0 {
		return path
	}
	return path + "?" + q.Encode()
}

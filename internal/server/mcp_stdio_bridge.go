package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ReadLocalMemoryHTTPToken resolves the local daemon bearer token for stdio-to-HTTP MCP bridging.
func ReadLocalMemoryHTTPToken(dataDir string) string {
	if tok := strings.TrimSpace(os.Getenv("NEKTAR_MEMORY_TOKEN")); tok != "" {
		return tok
	}
	if tok := strings.TrimSpace(os.Getenv("NEKTAR_HTTP_TOKEN")); tok != "" {
		return tok
	}
	if dataDir == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(dataDir, "http-token")) //nolint:gosec // local daemon token
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// BridgeStdioToHTTP forwards newline-delimited JSON-RPC frames on r/w to a live loopback
// nektar-memory daemon's Streamable HTTP /mcp endpoint so multiple IDE/agent MCP clients
// share one live daemon without opening concurrent SQLite connections.
type mcpStdioBridge struct {
	hc        *http.Client
	endpoint  string
	token     string
	clientID  string
	sessionID string
	w         io.Writer
}

func BridgeStdioToHTTP(ctx context.Context, r io.Reader, w io.Writer, baseURL, token string) error {
	return BridgeStdioToHTTPWithClient(ctx, r, w, baseURL, token, "")
}

// BridgeStdioToHTTPWithClient forwards stdio JSON-RPC frames over HTTP and preserves caller identity in X-Nektar-Client.
func BridgeStdioToHTTPWithClient(ctx context.Context, r io.Reader, w io.Writer, baseURL, token, clientID string) error {
	b := &mcpStdioBridge{
		hc:       &http.Client{Timeout: 60 * time.Second},
		endpoint: strings.TrimRight(baseURL, "/") + "/mcp",
		token:    token,
		clientID: strings.TrimSpace(clientID),
		w:        w,
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), 16<<20)

	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		if err := b.forwardFrame(ctx, line); err != nil {
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return err
		}
	}
	return scanner.Err()
}

func (b *mcpStdioBridge) forwardFrame(ctx context.Context, line []byte) error {
	b.captureClientInfo(line)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.endpoint, bytes.NewReader(line))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if b.token != "" {
		req.Header.Set("Authorization", "Bearer "+b.token)
	}
	if b.clientID != "" {
		req.Header.Set("X-Nektar-Client", b.clientID)
	}
	if b.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", b.sessionID)
	}
	resp, err := b.hc.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return context.Canceled
		}
		return fmt.Errorf("mcp bridge to %s: %w", b.endpoint, err)
	}
	if sid := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id")); sid != "" {
		b.sessionID = sid
	}
	body, rErr := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	_ = resp.Body.Close()
	if rErr != nil {
		return rErr
	}
	if resp.StatusCode == http.StatusAccepted || len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("mcp bridge HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		return writeSSEJSONDataLines(b.w, body)
	}
	if trimmed := bytes.TrimSpace(body); json.Valid(trimmed) {
		if _, err := b.w.Write(append(trimmed, '\n')); err != nil {
			return err
		}
	}
	return nil
}

func (b *mcpStdioBridge) captureClientInfo(line []byte) {
	if !bytes.Contains(line, []byte(`"initialize"`)) {
		return
	}
	var env struct {
		Method string `json:"method"`
		Params struct {
			ClientInfo struct {
				Name string `json:"name"`
			} `json:"clientInfo"`
		} `json:"params"`
	}
	if json.Unmarshal(line, &env) != nil || env.Method != "initialize" {
		return
	}
	if n := strings.TrimSpace(env.Params.ClientInfo.Name); n != "" {
		if b.clientID == "" || (strings.EqualFold(b.clientID, "mcp") && !strings.EqualFold(n, "mcp")) {
			b.clientID = n
		}
	}
}

func writeSSEJSONDataLines(w io.Writer, raw []byte) error {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(ln, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(ln, "data:"))
		if payload == "" || !json.Valid([]byte(payload)) {
			continue
		}
		if _, err := io.WriteString(w, payload+"\n"); err != nil {
			return err
		}
	}
	return sc.Err()
}

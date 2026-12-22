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
	sessionID string
	w         io.Writer
}

func BridgeStdioToHTTP(ctx context.Context, r io.Reader, w io.Writer, baseURL, token string) error {
	b := &mcpStdioBridge{
		hc:       &http.Client{Timeout: 60 * time.Second},
		endpoint: strings.TrimRight(baseURL, "/") + "/mcp",
		token:    token,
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
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.endpoint, bytes.NewReader(line))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if b.token != "" {
		req.Header.Set("Authorization", "Bearer "+b.token)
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

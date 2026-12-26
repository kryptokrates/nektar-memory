package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mattn/go-isatty"

	"github.com/kryptokrates/nektar-memory/internal/service"
)

func readDaemonAuthToken(g globalFlags) string {
	for _, k := range []string{"NEKTAR_MEMORY_TOKEN", "NEKTAR_HTTP_TOKEN"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	dir := resolveDefaultDataDir(g)
	if dir == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(dir, "http-token"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func daemonDoJSON(ctx context.Context, g globalFlags, method, path string, body any) ([]byte, int, error) {
	baseURL := "http://" + g.listenAddr()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, baseURL+path, rdr)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := readDaemonAuthToken(g); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	hc := &http.Client{Timeout: 2 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return out, resp.StatusCode, nil
}

func formatCountdown(sec int64) string {
	if sec <= 0 {
		return "expiring"
	}
	m := sec / 60
	s := sec % 60
	if m > 0 {
		return fmt.Sprintf("%dm %02ds left", m, s)
	}
	return fmt.Sprintf("%ds left", s)
}

func cmdUndo(args []string) error {
	var g globalFlags
	var captureID string
	var listOnly, asJSON bool

	fs := flag.NewFlagSet("undo", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&captureID, "id", "", "Specific pending capture ID to undo (defaults to most recent)")
	fs.BoolVar(&listOnly, "list", false, "List recent auto-saved memories still inside the 5-minute undo window")
	fs.BoolVar(&asJSON, "json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if captureID == "" && fs.NArg() > 0 {
		captureID = strings.TrimSpace(fs.Arg(0))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	isTTY := isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd())

	if listOnly {
		raw, code, err := daemonDoJSON(ctx, g, http.MethodGet, "/v1/grace", nil)
		if err != nil {
			if asJSON || !isTTY {
				return printJSON(map[string]any{"ok": true, "count": 0, "items": []any{}, "daemonRunning": false})
			}
			fmt.Println("No pending auto-saved memories (background service is not running).")
			return nil
		}
		if code != http.StatusOK {
			return fmt.Errorf("undo list failed (HTTP %d): %s", code, strings.TrimSpace(string(raw)))
		}
		var resp struct {
			OK    bool                      `json:"ok"`
			Count int                       `json:"count"`
			Items []service.PendingUndoItem `json:"items"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			return err
		}
		if asJSON || !isTTY {
			return printJSON(resp)
		}
		if len(resp.Items) == 0 {
			fmt.Println("No pending auto-saved memories inside the 5-minute undo window.")
			return nil
		}
		fmt.Printf("Pending Auto-Saves Inside 5-Minute Undo Window (%d):\n", len(resp.Items))
		for _, it := range resp.Items {
			fmt.Printf("  • %s  [%s]  %s (%s)\n", it.ID, formatCountdown(it.RemainingSec), it.Preview, it.Space)
		}
		fmt.Println("\nRun `nektar-memory undo` to cancel the newest item before Clock Anchoring.")
		return nil
	}

	raw, code, err := daemonDoJSON(ctx, g, http.MethodPost, "/v1/grace/undo", map[string]any{
		"captureId": captureID,
	})
	if err != nil {
		return errors.New("undo: background memory service is not running (nothing pending in the 5-minute undo window)")
	}
	if code == http.StatusNotFound {
		return service.ErrNoPendingUndo
	}
	if code != http.StatusOK {
		return fmt.Errorf("undo failed (HTTP %d): %s", code, strings.TrimSpace(string(raw)))
	}
	var res service.UndoResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	if asJSON || !isTTY {
		return printJSON(res)
	}
	fmt.Printf("✓ Undone before Clock Anchoring: %s\n", res.Preview)
	if res.Seq > 0 {
		fmt.Printf("  Removed %s#%d from local memory.\n", res.Space, res.Seq)
	}
	return nil
}

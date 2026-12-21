package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-memory/internal/dock"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

// cmdPulse renders a calm, 6-line live summary when a human runs bare `nektar-memory` in a TTY.
func cmdPulse() error {
	var g globalFlags
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	baseURL := "http://" + g.listenAddr()
	daemonUp := probeDaemonHealth(ctx, baseURL, 150*time.Millisecond)

	var connected []string
	for _, st := range dock.DetectAll("") {
		if st.Docked {
			connected = append(connected, st.Label)
		}
	}

	var stats *memindex.WorkImpactStats
	var pending []service.PendingUndoItem

	if daemonUp {
		if raw, code, err := daemonDoJSON(ctx, g, http.MethodGet, "/v1/stats/impact", nil); err == nil && code == http.StatusOK {
			var parsed struct {
				Stats *memindex.WorkImpactStats `json:"stats"`
			}
			if json.Unmarshal(raw, &parsed) == nil && parsed.Stats != nil {
				stats = parsed.Stats
			}
		}
		if raw, code, err := daemonDoJSON(ctx, g, http.MethodGet, "/v1/grace", nil); err == nil && code == http.StatusOK {
			var parsed struct {
				Items []service.PendingUndoItem `json:"items"`
			}
			if json.Unmarshal(raw, &parsed) == nil {
				pending = parsed.Items
			}
		}
	} else {
		if app, err := openApp(ctx, g); err == nil {
			defer func() { _ = app.Close() }()
			stats, _ = app.WorkImpactStats(ctx)
		}
	}

	state := "idle (auto-starts on first agent hook)"
	if daemonUp {
		state = "active (" + g.listenAddr() + ")"
	}
	if len(connected) > 0 {
		shown := connected
		suffix := ""
		if len(shown) > 4 {
			suffix = fmt.Sprintf(" +%d", len(shown)-4)
			shown = shown[:4]
		}
		state += " · " + strings.Join(shown, ", ") + suffix
	}

	fmt.Printf("nektar · %s\n\n", state)
	if len(connected) == 0 {
		fmt.Println("  Agents   : none connected yet → nektar setup")
	}
	if stats == nil || stats.TotalSessions == 0 {
		fmt.Println("  Memory   : ready for your first completed task")
		fmt.Println("  Try now  : nektar demo -open")
	} else {
		fmt.Printf("  Today    : %d verified fix(es) · %d dead-end(s) discarded (%d total verified)\n",
			stats.VerifiedToday, stats.DiscardedToday, stats.VerifiedTotal)
		if stats.TotalReuses > 0 {
			fmt.Printf("  Reused   : %d× across agents (~%d steps saved)\n", stats.TotalReuses, stats.EstimatedSavedSteps)
		} else if stats.EstimatedSavedSteps > 0 {
			fmt.Printf("  Ready    : ~%d steps of verified work ready for reuse\n", stats.EstimatedSavedSteps)
		}
		if len(pending) > 0 {
			fmt.Printf("  Undo     : %d recent save (%s) → nektar undo\n", len(pending), formatCountdown(pending[0].RemainingSec))
		}
		if stats.LatestTitle != "" {
			title := stats.LatestTitle
			if len(title) > 58 {
				title = title[:55] + "..."
			}
			fmt.Printf("  Latest   : %q → nektar share -open\n", title)
		}
	}
	fmt.Println("\nRun 'nektar --help' for everyday commands or 'nektar protect' to arm pre-tool safety rules.")
	return nil
}

// openInDefaultBrowser opens a local .proof.html file in the user's default browser without blocking.
func openInDefaultBrowser(targetPath string) error {
	abs, err := filepath.Abs(strings.TrimSpace(targetPath))
	if err != nil {
		return err
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.CommandContext(context.Background(), "rundll32", "url.dll,FileProtocolHandler", abs) //nolint:gosec // local file chosen by user CLI flag
	case "darwin":
		cmd = exec.CommandContext(context.Background(), "open", abs) //nolint:gosec // local file chosen by user CLI flag
	default:
		cmd = exec.CommandContext(context.Background(), "xdg-open", abs) //nolint:gosec // local file chosen by user CLI flag
	}
	return cmd.Start()
}

// copyToClipboard writes plain text to the native OS clipboard (best-effort across Windows/macOS/Linux).
func copyToClipboard(text string) error {
	var candidates [][]string
	switch runtime.GOOS {
	case "windows":
		candidates = [][]string{{"clip"}}
	case "darwin":
		candidates = [][]string{{"pbcopy"}}
	default:
		candidates = [][]string{{"wl-copy"}, {"xclip", "-selection", "clipboard"}, {"xsel", "--clipboard", "--input"}}
	}
	var lastErr error
	for _, argv := range candidates {
		if _, err := exec.LookPath(argv[0]); err != nil {
			lastErr = err
			continue
		}
		cmd := exec.CommandContext(context.Background(), argv[0], argv[1:]...) //nolint:gosec // standard OS clipboard utility
		cmd.Stdin = strings.NewReader(text)
		if err := cmd.Run(); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}
	if lastErr == nil {
		return fmt.Errorf("no clipboard utility found")
	}
	return lastErr
}

// discoverObsidianVaults inspects Obsidian's local registry (read-only) and returns existing vault directories.
func discoverObsidianVaults() []string {
	var cfgPaths []string
	if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
		cfgPaths = append(cfgPaths, filepath.Join(appData, "obsidian", "obsidian.json"))
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cfgPaths = append(cfgPaths,
			filepath.Join(home, "Library", "Application Support", "obsidian", "obsidian.json"),
			filepath.Join(home, ".config", "obsidian", "obsidian.json"),
		)
	}
	seen := make(map[string]bool)
	var vaults []string
	for _, p := range cfgPaths {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var reg struct {
			Vaults map[string]struct {
				Path string `json:"path"`
			} `json:"vaults"`
		}
		if json.Unmarshal(raw, &reg) != nil {
			continue
		}
		for _, v := range reg.Vaults {
			vp := filepath.Clean(strings.TrimSpace(v.Path))
			if vp == "" || seen[vp] {
				continue
			}
			if st, statErr := os.Stat(vp); statErr == nil && st.IsDir() {
				seen[vp] = true
				vaults = append(vaults, vp)
			}
		}
	}
	sort.Strings(vaults)
	return vaults
}

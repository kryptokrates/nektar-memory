package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/mattn/go-isatty"

	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

// cmdRecent displays the latest automatically captured agent work logs and memories
// with step counts, estimated steps saved, and a 1-line `share` command for each item.
func cmdRecent(args []string) error {
	var g globalFlags
	var space string
	var limit int
	var todayOnly, asJSON bool

	fs := flag.NewFlagSet("recent", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&space, "space", "", "Optional Space filter")
	fs.IntVar(&limit, "limit", 8, "Max recent work logs to show")
	fs.BoolVar(&todayOnly, "today", false, "Only show work captured in the last 24 hours")
	fs.BoolVar(&asJSON, "json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	caps, err := app.Index.SearchSessions(ctx, "", space, limit)
	if err != nil {
		return err
	}
	cutoff := time.Now().Add(-24 * time.Hour).Unix()
	filtered := make([]memindex.SessionCapsule, 0, len(caps))
	totalSaved := 0
	promotedCount := 0
	for _, c := range caps {
		if todayOnly && c.UpdatedUnix < cutoff {
			continue
		}
		filtered = append(filtered, c)
		totalSaved += c.SavedStepsEst
		if c.PromotedSeq > 0 {
			promotedCount++
		}
	}

	payload := map[string]any{
		"ok":                  true,
		"count":               len(filtered),
		"autoPromotedCount":   promotedCount,
		"estimatedStepsSaved": totalSaved,
		"workLogs":            filtered,
	}
	isTTY := isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd())
	if asJSON || !isTTY {
		return printJSON(payload)
	}

	if len(filtered) == 0 {
		fmt.Println("No automatic agent work logs captured yet.")
		fmt.Println("  Try the 60s demo : nektar-memory demo")
		fmt.Println("  Connect agents   : nektar-memory setup")
		return nil
	}

	fmt.Printf("Recent Agent Work Logs (%d captured · %d auto-verified · ~%d steps reusable)\n", len(filtered), promotedCount, totalSaved)
	fmt.Println(strings.Repeat("-", 72))
	for _, c := range filtered {
		ts := time.Unix(c.UpdatedUnix, 0).Local().Format("2006-01-02 15:04")
		badge := "layer-2 working"
		if c.IsDiscarded() {
			badge = "layer-2 discarded dead-end"
		} else if c.PromotedSeq > 0 {
			badge = fmt.Sprintf("layer-3 %s #%d", c.QualityTier, c.PromotedSeq)
		}
		goal := strings.TrimSpace(c.PromptGoal)
		if goal == "" {
			goal = c.SessionID
		}
		if len(goal) > 74 {
			goal = goal[:71] + "..."
		}
		fmt.Printf("\n  [%s] %s (%s · %s)\n", badge, goal, c.Client, ts)
		fmt.Printf("    steps : %d research · %d file(s) edited · %d check(s)",
			len(c.ResearchSteps), len(c.FilesModified), len(c.VerificationRuns))
		if c.SavedStepsEst > 0 {
			fmt.Printf(" · saves ~%d steps", c.SavedStepsEst)
		}
		fmt.Println()
		if c.ReceiptToken != "" {
			fmt.Printf("    proof : %s\n", c.ReceiptToken)
		}
		fmt.Printf("    share : nektar-memory share %s\n", c.SessionID)
	}
	fmt.Println()
	return nil
}

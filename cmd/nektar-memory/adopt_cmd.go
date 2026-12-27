package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/mattn/go-isatty"

	"github.com/kryptokrates/nektar-memory/internal/service"
)

// cmdAdopt strictly verifies and imports a canonical MemoryPacket ("nektar-memory-packet").
// .receipt.json files are verify-only; use `nektar verify <file>` for receipts.
func cmdAdopt(args []string) error {
	var g globalFlags
	var space, branch, hubURL, bboxOffice string
	var dryRun, offline, inbox, asJSON bool

	fs := flag.NewFlagSet("adopt", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&space, "space", "", "Target Space (auto-detected from current project folder or 'personal')")
	fs.StringVar(&branch, "branch", "main", "Target branch")
	fs.BoolVar(&dryRun, "dry-run", false, "Verify MemoryPacket and preview without importing")
	fs.BoolVar(&dryRun, "preview", false, "Alias for -dry-run")
	fs.BoolVar(&offline, "offline", false, "Skip online Overlay/SPV freshness check (reports UNCHECKED_OFFLINE)")
	fs.BoolVar(&inbox, "inbox", false, "Drain and adopt verified incoming LightBSV bbox MemoryPackets into local quarantine")
	fs.StringVar(&hubURL, "hub", "", "Optional Overlay Hub URL for -inbox")
	fs.StringVar(&bboxOffice, "office", "", "Optional bbox office filter for -inbox")
	fs.BoolVar(&asJSON, "json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !inbox && fs.NArg() == 0 {
		return errors.New("usage: nektar-memory adopt [-space <space>] [-offline] [-inbox] [<packet.json>]")
	}
	source := ""
	if fs.NArg() > 0 {
		source = strings.TrimSpace(fs.Arg(0))
	}
	cwd, _ := os.Getwd()

	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	res, err := app.AdoptMemoryPacket(ctx, service.AdoptRequest{
		Source:     source,
		Space:      space,
		Branch:     branch,
		CWD:        cwd,
		DryRun:     dryRun,
		Offline:    offline,
		Inbox:      inbox,
		HubURL:     strings.TrimSpace(hubURL),
		BboxOffice: strings.TrimSpace(bboxOffice),
	})
	if err != nil {
		return err
	}

	isTTY := isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd())
	if asJSON || !isTTY {
		return printJSON(res)
	}

	if res.DryRun {
		fmt.Printf("✓ MemoryPacket Verified (Preview — not imported yet)\n")
	} else {
		fmt.Printf("✓ Imported MemoryPacket into %s (%d fragment(s), marked tainted for local safety)\n", res.TargetSpace, res.ImportedFrags)
	}
	if res.OriginSignerPub != "" {
		short := res.OriginSignerPub
		if len(short) > 20 {
			short = short[:20] + "…"
		}
		fmt.Printf("  Origin key  : %s (from %s · %d hop(s))\n", short, res.OriginRepo, res.HopCount)
	}
	if res.UnbundledRefs > 0 {
		fmt.Printf("  Lineage     : %d unbundled/redacted parent ref(s) preserved as hash commitments\n", res.UnbundledRefs)
	}
	if res.FreshnessWarn != "" {
		fmt.Printf("  Freshness   : [%s] %s\n", res.FreshnessStatus, res.FreshnessWarn)
	} else if res.FreshnessStatus != "" {
		fmt.Printf("  Freshness   : %s\n", res.FreshnessStatus)
	}
	fmt.Printf("  Note        : %s\n", res.TruthNote)
	return nil
}

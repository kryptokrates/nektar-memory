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

// cmdAdopt verifies a shared Proof Card link (`https://nektar.run/verify#archive=...` or `#bundle=...`),
// `.proof.html`, `.zip`, or `.receipt.json` 100% offline and imports the verified solution into
// quarantined `memory/adopted/` so local coding agents can immediately reuse it.
func cmdAdopt(args []string) error {
	var g globalFlags
	var space, branch string
	var dryRun, asJSON bool

	fs := flag.NewFlagSet("adopt", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&space, "space", "", "Target Space (auto-detected from current project folder or 'personal')")
	fs.StringVar(&branch, "branch", "main", "Target branch")
	fs.BoolVar(&dryRun, "dry-run", false, "Verify Proof Card offline and preview without saving")
	fs.BoolVar(&dryRun, "preview", false, "Alias for -dry-run")
	fs.BoolVar(&asJSON, "json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: nektar-memory adopt [-space <space>] <proof-card-url | card.proof.html | archive.zip | receipt.json>")
	}
	source := strings.TrimSpace(fs.Arg(0))
	cwd, _ := os.Getwd()

	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	res, err := app.AdoptProofCard(ctx, service.AdoptRequest{
		Source: source,
		Space:  space,
		Branch: branch,
		CWD:    cwd,
		DryRun: dryRun,
	})
	if err != nil {
		return err
	}

	isTTY := isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd())
	if asJSON || !isTTY {
		return printJSON(res)
	}

	if res.DryRun {
		fmt.Printf("✓ Proof Card Verified Offline (Preview — not saved yet)\n")
	} else {
		fmt.Printf("✓ Adopted Verified Memory — %s\n", res.Title)
	}
	fmt.Printf("  Space       : %s (%s)\n", res.TargetSpace, res.AdoptedPath)
	if res.SignerPub != "" {
		short := res.SignerPub
		if len(short) > 20 {
			short = short[:20] + "…"
		}
		fmt.Printf("  Verified key: %s (signature & SHA-256 intact)\n", short)
	}
	if res.StrippedDirectives > 0 {
		fmt.Printf("  Quarantine  : stripped %d foreign authority directive(s)\n", res.StrippedDirectives)
	}
	if !res.DryRun {
		fmt.Printf("  Ready       : your connected agents (Claude, Cursor, Codex, OpenBot) can now recall #%d immediately.\n", res.Seq)
	}
	return nil
}

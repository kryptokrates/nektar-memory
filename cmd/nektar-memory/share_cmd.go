package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mattn/go-isatty"

	"github.com/kryptokrates/nektar-memory/internal/service"
)

// cmdProof previews the Shared vs. Private boundary and exports the latest verified work session
// as a signed offline `.zip` bundle (verified in the local Nektar app or `nektar verify`).
func cmdProof(args []string) error {
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "help" {
			fmt.Println(`Usage: nektar proof [-out bundle.zip] [-preview]

Preview Shared vs. Private boundaries and export a signed offline .zip proof bundle (verify in the local Nektar app or with 'nektar verify').`)
			return nil
		}
	}
	return cmdShare(args)
}

func cmdShare(args []string) error {
	var g globalFlags
	var space, branch, sessionID, title, text, outFile, portalURL string
	var seq int64
	var previewOnly, harvestSecrets, wholeSpace, allowDraft, anchor, openCard, copyMD, noFile, asJSON bool

	fs := flag.NewFlagSet("share", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&space, "space", "", "Source Space (auto-detected from current folder or latest work session)")
	fs.StringVar(&branch, "branch", "main", "Branch name")
	fs.StringVar(&sessionID, "session", "", "Specific work session ID to share (defaults to latest)")
	fs.Int64Var(&seq, "seq", 0, "Specific note #seq to share")
	fs.StringVar(&title, "title", "", "Optional Proof Card title override")
	fs.StringVar(&text, "text", "", "Optional Markdown text to preview and share")
	fs.StringVar(&outFile, "out", "", "Output path for signed offline proof archive (.zip)")
	fs.StringVar(&portalURL, "portal", "", "Optional custom self-hosted verify portal URL")
	fs.BoolVar(&previewOnly, "preview", false, "Preview 'Shared vs. Private' without writing a file")
	fs.BoolVar(&previewOnly, "dry-run", false, "Alias for -preview")
	fs.BoolVar(&openCard, "open", false, "Deprecated no-op (proofs are now verified in the local Nektar app)")
	fs.BoolVar(&copyMD, "copy", false, "Copy the concise Markdown summary for GitHub PRs / Slack to clipboard")
	fs.BoolVar(&noFile, "no-file", false, "Do not write a file on disk (print preview/summary only)")
	fs.BoolVar(&harvestSecrets, "harvest", true, "Vault any detected secrets into encrypted local Secret Doors")
	fs.BoolVar(&wholeSpace, "whole-space", false, "Export full Space archive (redacting private/locked notes as hash stubs)")
	fs.BoolVar(&allowDraft, "allow-draft", false, "Allow sharing an unverified or failed Flight-Recorder draft explicitly")
	fs.BoolVar(&anchor, "anchor", false, "Trigger immediate timestamping before generating Proof Card")
	fs.BoolVar(&asJSON, "json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if sessionID == "" && seq == 0 && text == "" && fs.NArg() > 0 {
		arg := strings.TrimSpace(fs.Arg(0))
		if raw, err := os.ReadFile(arg); err == nil {
			text = string(raw)
			if title == "" {
				title = strings.TrimSuffix(filepath.Base(arg), filepath.Ext(arg))
			}
		} else {
			sessionID = arg
		}
	}

	cwd, _ := os.Getwd()
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	res, err := app.Share(ctx, service.ShareRequest{
		Space:           space,
		Branch:          branch,
		SessionID:       sessionID,
		Seq:             seq,
		Title:           title,
		Text:            text,
		CWD:             cwd,
		DryRun:          previewOnly,
		HarvestSecrets:  harvestSecrets,
		WholeSpace:      wholeSpace,
		AllowDraft:      allowDraft,
		AutoAnchor:      anchor,
		VerifyPortalURL: portalURL,
	})
	if err != nil {
		return err
	}

	isTTY := os.Getenv("NEKTAR_FORCE_TTY") == "1" || isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd())
	var writtenFile string
	if !previewOnly && !noFile {
		target := strings.TrimSpace(outFile)
		if target != "" {
			cleanOut := filepath.Clean(target)
			if err := os.WriteFile(cleanOut, res.ArchiveBytes, 0o600); err != nil {
				return err
			}
			writtenFile = cleanOut
		}
	}

	copied := false
	_ = copyMD
	opened := false
	_ = openCard

	if asJSON || !isTTY {
		return printJSON(res)
	}

	printHumanSharePreview(res, writtenFile, opened, copied)
	return nil
}

func printHumanSharePreview(res *service.ShareResult, writtenFile string, opened, copied bool) {
	if res == nil {
		return
	}
	if res.DryRun {
		fmt.Printf("Share Preview — %s (nothing written yet)\n\n", res.Title)
	} else {
		fmt.Printf("✓ Signed Offline Proof Bundle Ready — %s\n\n", res.Title)
	}

	fmt.Println("  [SHARED] What readers can see & verify offline:")
	for _, item := range res.Shared {
		fmt.Printf("    + %s\n", item.Label)
	}
	fmt.Println()
	fmt.Println("  [PRIVATE] What stays strictly on your machine:")
	for _, item := range res.KeptPrivate {
		fmt.Printf("    * %s\n", item.Label)
	}
	fmt.Println()

	if res.DryRun {
		fmt.Println("  Run without -preview and pass -out bundle.zip to write the signed proof bundle (verify in the local Nektar app or with `nektar verify`).")
		return
	}
	if writtenFile != "" {
		fmt.Printf("  Proof Bundle: %s\n", writtenFile)
		fmt.Printf("  Verify      : open in the local Nektar app or run: nektar verify %q\n", writtenFile)
		fmt.Printf("  Adopt CLI   : nektar adopt %q\n", writtenFile)
	}
	_ = opened
	if copied {
		fmt.Println("  Clipboard  : copied 5-line Markdown summary (ready for GitHub PR / Slack)")
	}
	fmt.Printf("\n  Note: %s\n", res.TruthNote)
}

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

func cmdShare(args []string) error {
	var g globalFlags
	var space, branch, sessionID, title, text, outFile, portalURL string
	var seq int64
	var previewOnly, harvestSecrets, wholeSpace, allowDraft, anchor, asJSON bool

	fs := flag.NewFlagSet("share", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&space, "space", "", "Source Space (auto-detected from current folder or latest work session)")
	fs.StringVar(&branch, "branch", "main", "Branch name")
	fs.StringVar(&sessionID, "session", "", "Specific work session ID to share (defaults to latest)")
	fs.Int64Var(&seq, "seq", 0, "Specific note #seq to share")
	fs.StringVar(&title, "title", "", "Optional Proof Card title override")
	fs.StringVar(&text, "text", "", "Optional Markdown text to preview and share")
	fs.StringVar(&outFile, "out", "", "Write standalone Proof Card (.proof.html) or signed archive (.zip)")
	fs.StringVar(&portalURL, "portal", "", "Verify portal base URL (default https://nektar.run/verify)")
	fs.BoolVar(&previewOnly, "preview", false, "Preview 'What is shared' vs 'What stays private' without creating a Proof Card")
	fs.BoolVar(&previewOnly, "dry-run", false, "Alias for -preview")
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

	var writtenFile string
	if !previewOnly && strings.TrimSpace(outFile) != "" {
		cleanOut := filepath.Clean(strings.TrimSpace(outFile))
		if strings.EqualFold(filepath.Ext(cleanOut), ".zip") {
			if err := os.WriteFile(cleanOut, res.ArchiveBytes, 0o600); err != nil {
				return err
			}
		} else {
			cardHTML := service.RenderStandaloneProofCardHTML(res)
			if err := os.WriteFile(cleanOut, cardHTML, 0o600); err != nil {
				return err
			}
		}
		writtenFile = cleanOut
	}

	isTTY := isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd())
	if asJSON || !isTTY {
		payload := map[string]any{
			"result": res,
		}
		if writtenFile != "" {
			payload["out"] = writtenFile
		}
		return printJSON(res)
	}

	printHumanSharePreview(res, writtenFile)
	return nil
}

func printHumanSharePreview(res *service.ShareResult, writtenFile string) {
	if res == nil {
		return
	}
	if res.DryRun {
		fmt.Printf("Share Preview — %s (nothing shared yet)\n\n", res.Title)
	} else {
		fmt.Printf("✓ Proof Card Ready — %s\n\n", res.Title)
	}

	fmt.Println("  [SHARED] What readers can see & verify:")
	for _, item := range res.Shared {
		fmt.Printf("    + %s\n", item.Label)
	}
	fmt.Println()
	fmt.Println("  [PRIVATE] What stays strictly on your device:")
	for _, item := range res.KeptPrivate {
		fmt.Printf("    * %s\n", item.Label)
	}
	fmt.Println()

	if res.DryRun {
		fmt.Println("  Run without -preview to generate your 1-click Proof Card link.")
		return
	}
	if res.ProofCardURL != "" {
		fmt.Printf("  1-Click Proof Card (no account, checked 100%% offline in browser):\n    %s\n", res.ProofCardURL)
	}
	if writtenFile != "" {
		fmt.Printf("  Saved file:\n    %s\n", writtenFile)
	}
	fmt.Printf("\n  Note: %s\n", res.TruthNote)
}

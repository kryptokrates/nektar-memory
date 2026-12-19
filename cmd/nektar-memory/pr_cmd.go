package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/mattn/go-isatty"

	"github.com/kryptokrates/nektar-memory/internal/service"
)

func cmdPR(args []string) error {
	sub := "attach"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch strings.ToLower(strings.TrimSpace(args[0])) {
		case "attach", "verify", "help":
			sub = strings.ToLower(strings.TrimSpace(args[0]))
			rest = args[1:]
		}
	}
	if sub == "help" || (len(args) > 0 && (args[0] == "-h" || args[0] == "--help")) {
		printPRUsage()
		return nil
	}
	if sub == "verify" {
		return cmdPRVerify(rest)
	}
	return cmdPRAttach(rest)
}

func printPRUsage() {
	fmt.Println(`Usage:
  nektar pr [attach] [flags] [pr-number|url]   Attach/update Verified Agent Work Proof on a GitHub PR
  nektar pr --md                               Print the signed Markdown PR block (no GitHub API call)
  nektar pr --copy                             Copy the signed Markdown PR block to clipboard
  nektar pr verify [pr-number|url|file.md|-]   Verify a PR's embedded Nektar Work Proof 100% offline`)
}

func cmdPRAttach(args []string) error {
	var g globalFlags
	var prTarget, space, branch, sessionID, title string
	var seq int64
	var printMD, copyMD, asComment, allowDraft, asJSON bool

	fs := flag.NewFlagSet("pr", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&prTarget, "pr", "", "GitHub PR number or URL (defaults to current branch's open PR)")
	fs.StringVar(&space, "space", "", "Source Space (auto-detected from current repo or latest session)")
	fs.StringVar(&branch, "branch", "main", "Space branch")
	fs.StringVar(&sessionID, "session", "", "Specific work session ID")
	fs.Int64Var(&seq, "seq", 0, "Specific note #seq")
	fs.StringVar(&title, "title", "", "Optional Proof Card title override")
	fs.BoolVar(&printMD, "md", false, "Print the signed GitHub PR Markdown block to stdout without calling gh")
	fs.BoolVar(&copyMD, "copy", false, "Copy the signed GitHub PR Markdown block to clipboard")
	fs.BoolVar(&asComment, "comment", false, "Post as a PR comment instead of updating the PR description body")
	fs.BoolVar(&allowDraft, "allow-draft", false, "Allow attaching an unverified or draft session explicitly")
	fs.BoolVar(&asJSON, "json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if prTarget == "" && fs.NArg() > 0 {
		prTarget = strings.TrimSpace(fs.Arg(0))
	}

	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	cwd, _ := os.Getwd()
	res, err := app.BuildGitHubPRProofBlock(ctx, service.ShareRequest{
		Space:      space,
		Branch:     branch,
		SessionID:  sessionID,
		Seq:        seq,
		Title:      title,
		CWD:        cwd,
		AllowDraft: allowDraft,
	})
	if err != nil {
		return err
	}

	copied := false
	if copyMD {
		if copyToClipboard(res.MarkdownBlock) == nil {
			copied = true
		}
	}
	if printMD || (copyMD && prTarget == "") {
		return emitOfflinePRProofOutput(res, printMD, copied, asJSON)
	}

	prNum, prURL, err := publishPRProofViaGH(ctx, prTarget, res.MarkdownBlock, asComment)
	if err != nil {
		return err
	}

	isTTY := isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd()) || os.Getenv("NEKTAR_FORCE_TTY") == "1"
	if asJSON || !isTTY {
		mode := "body"
		if asComment {
			mode = "comment"
		}
		return printJSON(map[string]any{
			"ok":              true,
			"prNumber":        prNum,
			"prUrl":           prURL,
			"mode":            mode,
			"title":           res.Title,
			"secretsScrubbed": res.SecretsScrubbed,
			"signerPub":       res.SignerPub,
			"archiveSha256":   res.ArchiveSHA256,
		})
	}
	fmt.Printf("✓ Attached Verified Agent Work Proof to PR #%d (%s) — 0 secrets exposed.\n", prNum, prURL)
	return nil
}

func emitOfflinePRProofOutput(res *service.PRProofResult, printMD, copied, asJSON bool) error {
	if asJSON {
		return printJSON(res)
	}
	if !printMD && copied {
		fmt.Printf("✓ Copied Verified Agent Work Proof for %q to clipboard (%d secret(s) scrubbed).\n", res.Title, res.SecretsScrubbed)
		return nil
	}
	fmt.Println(res.MarkdownBlock)
	return nil
}

func publishPRProofViaGH(ctx context.Context, prTarget, markdownBlock string, asComment bool) (int, string, error) {
	ghCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	viewArgs := []string{"pr", "view"}
	if prTarget != "" {
		viewArgs = append(viewArgs, prTarget)
	}
	viewArgs = append(viewArgs, "--json", "number,url,body")
	outBytes, vErr := exec.CommandContext(ghCtx, "gh", viewArgs...).CombinedOutput() //nolint:gosec // read-only gh pr view
	if vErr != nil {
		return 0, "", fmt.Errorf("fetch GitHub PR via `gh pr view` (use `nektar pr --md` or `--copy` when offline): %w (%s)", vErr, strings.TrimSpace(string(outBytes)))
	}
	var prMeta struct {
		Number int    `json:"number"`
		URL    string `json:"url"`
		Body   string `json:"body"`
	}
	if err := json.Unmarshal(outBytes, &prMeta); err != nil {
		return 0, "", fmt.Errorf("decode `gh pr view` JSON: %w", err)
	}

	targetRef := prMeta.URL
	if targetRef == "" {
		targetRef = prTarget
	}
	subCmd := "edit"
	stdinPayload := service.MergePRBodyWithProofBlock(prMeta.Body, markdownBlock)
	if asComment {
		subCmd = "comment"
		stdinPayload = markdownBlock
	}
	mutArgs := []string{"pr", subCmd}
	if targetRef != "" {
		mutArgs = append(mutArgs, targetRef)
	}
	mutArgs = append(mutArgs, "--body-file", "-")
	mutCmd := exec.CommandContext(ghCtx, "gh", mutArgs...) //nolint:gosec // updates PR body/comment via stdin
	mutCmd.Stdin = bytes.NewBufferString(stdinPayload)
	if mOut, mErr := mutCmd.CombinedOutput(); mErr != nil {
		return 0, "", fmt.Errorf("gh pr %s failed: %w (%s)", subCmd, mErr, strings.TrimSpace(string(mOut)))
	}
	return prMeta.Number, prMeta.URL, nil
}

func cmdPRVerify(args []string) error {
	var asJSON, allowMissing bool
	fs := flag.NewFlagSet("pr verify", flag.ContinueOnError)
	fs.BoolVar(&asJSON, "json", false, "Emit machine-readable JSON")
	fs.BoolVar(&allowMissing, "allow-missing", false, "Exit 0 when a PR contains no Nektar proof block (for mixed human/AI repos)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	target := ""
	if fs.NArg() > 0 {
		target = strings.TrimSpace(fs.Arg(0))
	}

	var md string
	switch {
	case target == "-":
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 8<<20))
		if err != nil {
			return err
		}
		md = string(raw)
	case target != "" && fileExistsLocal(target):
		raw, err := os.ReadFile(target)
		if err != nil {
			return err
		}
		md = string(raw)
	default:
		ghCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		vArgs := []string{"pr", "view"}
		if target != "" {
			vArgs = append(vArgs, target)
		}
		vArgs = append(vArgs, "--json", "body", "-q", ".body")
		out, err := exec.CommandContext(ghCtx, "gh", vArgs...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("fetch PR body via `gh pr view`: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		md = string(out)
	}

	if allowMissing && !strings.Contains(md, service.PRProofMarkerStart) {
		if asJSON {
			return printJSON(map[string]any{"ok": true, "skipped": true, "reason": "no Nektar work proof block present on PR"})
		}
		fmt.Println("✓ No Nektar work proof block present on PR (allowed by --allow-missing).")
		return nil
	}

	ver, err := service.VerifyGitHubPRProofOffline(context.Background(), md)
	if err != nil {
		return err
	}
	if asJSON {
		if pErr := printJSON(ver); pErr != nil {
			return pErr
		}
		if !ver.OK {
			return errors.New(ver.Reason)
		}
		return nil
	}
	if !ver.OK {
		return fmt.Errorf("✗ PR Work Proof FAILED verification: %s", ver.Reason)
	}
	signer := ""
	if ver.ArchiveReport != nil && ver.ArchiveReport.SignerPub != "" {
		signer = ver.ArchiveReport.SignerPub
	}
	fmt.Printf("✓ Verified GitHub PR Agent Work Proof offline (verdict=%s, signer=%s)\n  %s\n", ver.Verdict, signer, ver.TruthNote)
	return nil
}

func fileExistsLocal(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

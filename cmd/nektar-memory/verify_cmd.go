package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mattn/go-isatty"

	"github.com/kryptokrates/nektar-memory/internal/service"
)

func cmdVerify(args []string) error {
	var g globalFlags
	var workspaceMode, strict, asJSON bool
	var cwdFlag, spaceFlag string
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.BoolVar(&workspaceMode, "workspace", false, "Audit the current workspace's Memory Space (integrity, trajectories, and live code drift)")
	fs.StringVar(&cwdFlag, "cwd", "", "Workspace directory override for code-drift verification")
	fs.StringVar(&spaceFlag, "space", "", "Memory Space override for workspace verification")
	fs.BoolVar(&strict, "strict", false, "Exit non-zero if any workspace memory is code-drifted or stale")
	fs.BoolVar(&asJSON, "json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx := context.Background()
	if workspaceMode || fs.NArg() == 0 {
		return runVerifyWorkspaceCLI(ctx, g, cwdFlag, spaceFlag, strict, asJSON)
	}
	return runVerifyTargetCLI(ctx, g, fs.Arg(0))
}

func runVerifyWorkspaceCLI(ctx context.Context, g globalFlags, cwdFlag, spaceFlag string, strict, asJSON bool) error {
	effCWD := strings.TrimSpace(cwdFlag)
	if effCWD == "" {
		effCWD, _ = os.Getwd()
	}
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	rep, err := app.VerifyWorkspaceMemory(ctx, effCWD, spaceFlag)
	if err != nil {
		return err
	}
	isTTY := (isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd()) || os.Getenv("NEKTAR_FORCE_TTY") == "1") && !asJSON
	if isTTY {
		printWorkspaceMemoryVerifyTTY(rep, effCWD)
	} else if pErr := printJSON(rep); pErr != nil {
		return pErr
	}
	if !rep.OK {
		return fmt.Errorf("verify workspace: %s", rep.Reason)
	}
	if strict && (rep.DriftedCount > 0 || rep.StaleCount > 0) {
		return fmt.Errorf("verify workspace (--strict): %d drifted and %d stale memory note(s)", rep.DriftedCount, rep.StaleCount)
	}
	return nil
}

func emitVerifyResultCLI(res *service.VerifyResult) error {
	if pErr := printJSON(res); pErr != nil {
		return pErr
	}
	if res == nil || res.OK {
		return nil
	}
	reason := strings.TrimSpace(res.Reason)
	if reason == "" && res.ArchiveReport != nil {
		reason = strings.TrimSpace(res.ArchiveReport.Reason)
	}
	if reason == "" {
		reason = "verification failed"
	}
	return fmt.Errorf("verify: %s", reason)
}

func runVerifyTargetCLI(ctx context.Context, g globalFlags, target string) error {
	if raw, rErr := os.ReadFile(target); rErr == nil && strings.Contains(string(raw), service.PRProofMarkerStart) {
		res, vErr := service.VerifyGitHubPRProofOffline(ctx, string(raw))
		if vErr != nil {
			return vErr
		}
		return emitVerifyResultCLI(res)
	}

	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	if strings.HasPrefix(target, "nektarr1.") {
		res, vErr := app.VerifyToken(ctx, target)
		if vErr != nil {
			return vErr
		}
		return emitVerifyResultCLI(res)
	}
	raw, rErr := os.ReadFile(target)
	if rErr != nil {
		if looksLikeFileTarget(target) {
			return errors.New("verify: file not found: " + target)
		}
		res, vErr := app.VerifyToken(ctx, target)
		if vErr != nil {
			return vErr
		}
		return emitVerifyResultCLI(res)
	}
	res, err := verifyLoadedFileBytes(ctx, app, target, raw)
	if err != nil {
		return err
	}
	return emitVerifyResultCLI(res)
}

func verifyLoadedFileBytes(ctx context.Context, app *service.App, target string, raw []byte) (*service.VerifyResult, error) {
	if strings.EqualFold(filepath.Ext(target), ".zip") {
		return app.VerifyArchiveBytes(ctx, raw)
	}
	if embeddedZip, ok := service.ExtractProofCardArchiveBytes(raw); ok {
		return app.VerifyArchiveBytes(ctx, embeddedZip)
	}
	return app.VerifyMarkdownFile(ctx, raw)
}

func looksLikeFileTarget(p string) bool {
	low := strings.ToLower(strings.TrimSpace(p))
	return strings.HasSuffix(low, ".md") ||
		strings.HasSuffix(low, ".zip") ||
		strings.HasSuffix(low, ".html") ||
		strings.HasSuffix(low, ".json") ||
		strings.ContainsAny(p, `/\`)
}

func formatFreshnessFindingBullet(f service.WorkspaceNoteFreshnessFinding) string {
	if f.Status == "stale" {
		return fmt.Sprintf("          • #%d stale   : %s (missing %s)", f.Seq, f.Title, strings.Join(f.MissingFiles, ", "))
	}
	files := append([]string(nil), f.DriftedFiles...)
	files = append(files, f.MissingFiles...)
	detail := strings.Join(files, ", ")
	if len(f.MissingSymbols) > 0 {
		detail += " [missing " + strings.Join(f.MissingSymbols, ", ") + "]"
	}
	return fmt.Sprintf("          • #%d drifted : %s (%s)", f.Seq, f.Title, detail)
}

func printWorkspaceMemoryVerifyTTY(rep *service.WorkspaceVerifyReport, cwd string) {
	loc := rep.RepoRoot
	if loc == "" {
		loc = cwd
	}
	fmt.Printf("Nektar Memory Verification — %s (%s)\n\n", rep.Space, filepath.ToSlash(loc))
	if rep.IntegrityOK {
		fmt.Printf("  ✓ [1/3] Cryptographic Integrity : OK (%d memories · %d commits · %d owner signatures verified)\n",
			rep.MemoryCount, rep.CommitCount, rep.OwnerSignedBlocksChecked)
	} else {
		fmt.Printf("  ✗ [1/3] Cryptographic Integrity : FAILED (%s)\n", strings.Join(rep.InvalidOwnerSignatures, "; "))
	}
	if rep.TrajectoryOK {
		fmt.Printf("  ✓ [2/3] Trajectory & Provenance : OK (%d test-verified fixes · %d agent notes · %d user notes)\n",
			rep.VerifiedWorkCount, rep.AgentNoteCount, rep.UserNoteCount)
	} else {
		fmt.Printf("  ✗ [2/3] Trajectory & Provenance : FAILED (%s)\n", strings.Join(rep.UnverifiedPromotions, "; "))
	}
	if rep.DriftedCount == 0 && rep.StaleCount == 0 {
		fmt.Printf("  ✓ [3/3] Live Code Freshness     : OK (%d fresh · %d timeless · 0 drifted · 0 stale)\n",
			rep.FreshCount, rep.TimelessCount)
	} else {
		fmt.Printf("  ⚠ [3/3] Live Code Freshness     : %d fresh · %d drifted · %d stale (deleted files)\n",
			rep.FreshCount, rep.DriftedCount, rep.StaleCount)
		for i, f := range rep.Findings {
			if i >= 5 {
				break
			}
			fmt.Println(formatFreshnessFindingBullet(f))
		}
	}
	fmt.Printf("\n  Truth boundary: %s\n", rep.TruthNote)
}

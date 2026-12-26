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

func cmdMaterialize(args []string) error {
	var g globalFlags
	var (
		space         string
		branch        string
		filterPath    string
		format        string
		atRef         string
		actor         string
		unseal        bool
		force         bool
		readOnlyChmod bool
		asJSON        bool
	)
	fs := flag.NewFlagSet("materialize", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&space, "space", "", "Source Memory Space name (auto-derived from workspace if omitted)")
	fs.StringVar(&branch, "branch", "main", "Source Git branch")
	fs.StringVar(&filterPath, "path", "", "Optional single logical file path inside the Space to reconstruct")
	fs.StringVar(&format, "format", "auto", "Output renderer profile: auto | md | obsidian | txt | llms-txt")
	fs.StringVar(&atRef, "at", "", "Optional historical commit hash prefix or tag name")
	fs.StringVar(&actor, "actor", "owner", "Local operator identity for optional Judge policy gate")
	fs.BoolVar(&unseal, "unseal", false, "Decrypt Vault Access Level fragments onto disk (local owner CLI only)")
	fs.BoolVar(&force, "force", false, "Overwrite target files even if manually modified on disk")
	fs.BoolVar(&readOnlyChmod, "chmod-readonly", false, "Mark materialized files OS read-only (0444)")
	fs.BoolVar(&asJSON, "json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: nektar materialize [flags] <out-dir-or-file>")
	}
	outTarget := strings.TrimSpace(fs.Arg(0))

	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	res, err := app.MaterializeOperatorCLI(ctx, service.MaterializeInput{
		Space:         space,
		Branch:        branch,
		OutPath:       outTarget,
		FilterPath:    filterPath,
		Format:        format,
		AtRef:         atRef,
		Unseal:        unseal,
		Force:         force,
		ReadOnlyChmod: readOnlyChmod,
		Actor:         actor,
	})
	if err != nil {
		return err
	}

	isTTY := os.Getenv("NEKTAR_FORCE_TTY") == "1" || isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd())
	if asJSON || !isTTY {
		return printJSON(res)
	}

	fmt.Printf("✓ Materialized Space %q (%s) -> %s\n", res.Space, res.Format, res.OutPath)
	fmt.Printf("  Written files : %d (unchanged: %d)\n", len(res.MaterializedFiles), len(res.UnchangedFiles))
	if res.RedactedLocks > 0 || res.UnsealedLocks > 0 {
		fmt.Printf("  Vault         : %d redacted placeholder(s), %d unsealed\n", res.RedactedLocks, res.UnsealedLocks)
	}
	for _, sk := range res.SkippedModifiedOnDisk {
		fmt.Printf("  ⚠ Skipped modified on disk: %s — %s\n", sk.Path, sk.Hint)
	}
	return nil
}

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func cmdBrainPack(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Println("Usage: nektar-memory brain-pack <keyring|rotate-epoch|export|verify|import> [flags]")
		return nil
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	var g globalFlags
	fs := flag.NewFlagSet("brain-pack "+sub, flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	space := fs.String("space", "personal", "Memory Space name")
	domains := fs.String("domains", "", "Comma-separated topic Domains to unlock (default: default)")
	publicOnly := fs.Bool("public-only", false, "Mint KeyRing for Public zone only (omit Working Memory)")
	minEpoch := fs.Uint64("min-epoch", 0, "Minimum GGM epoch")
	maxEpoch := fs.Uint64("max-epoch", 0, "Maximum GGM epoch")
	krPath := fs.String("keyring", "", "Path to scoped KeyRing JSON file")
	zipPath := fs.String("file", "", "Path to scoped Brain handoff archive")
	outPath := fs.String("out", "", "Output file path")
	issuerPub := fs.String("issuer-pub", "", "Expected issuer compressed pubkey hex")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	if sub == "verify" {
		rawZip, err := os.ReadFile(filepath.Clean(strings.TrimSpace(*zipPath))) //nolint:gosec // explicit operator CLI file path
		if err != nil {
			return err
		}
		rep, err := service.VerifyScopedBrainZip(rawZip, *issuerPub)
		if err != nil {
			return err
		}
		return printJSON(rep)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	return runBrainPackAction(ctx, app, sub, brainPackCLIArgs{
		space: *space, domains: *domains, publicOnly: *publicOnly, minEpoch: *minEpoch, maxEpoch: *maxEpoch,
		krPath: *krPath, zipPath: *zipPath, outPath: *outPath, issuerPub: *issuerPub,
	})
}

type brainPackCLIArgs struct {
	space      string
	domains    string
	publicOnly bool
	minEpoch   uint64
	maxEpoch   uint64
	krPath     string
	zipPath    string
	outPath    string
	issuerPub  string
}

func runBrainPackAction(ctx context.Context, app *service.App, sub string, a brainPackCLIArgs) error {
	switch sub {
	case "rotate-epoch":
		ep, err := app.RotateSpaceEpoch(a.space)
		if err != nil {
			return err
		}
		return printJSON(map[string]any{"ok": true, "space": a.space, "newEpoch": ep})
	case "keyring":
		var domList []string
		for _, d := range strings.Split(a.domains, ",") {
			if clean := strings.TrimSpace(d); clean != "" {
				domList = append(domList, clean)
			}
		}
		kr, err := app.IssueScopedBrainKeyRing(ctx, service.ScopedBrainKeyRingInput{
			Space: a.space, AllowedDomains: domList, PublicOnly: a.publicOnly, MinEpoch: a.minEpoch, MaxEpoch: a.maxEpoch,
		})
		if err != nil {
			return err
		}
		if out := strings.TrimSpace(a.outPath); out != "" {
			raw, _ := json.MarshalIndent(kr, "", "  ")
			if err := os.WriteFile(filepath.Clean(out), raw, 0o600); err != nil { //nolint:gosec // explicit operator CLI output path
				return err
			}
		}
		return printJSON(kr)
	case "export":
		var kr *lattice.KeyRing
		if kp := strings.TrimSpace(a.krPath); kp != "" {
			rawKR, err := os.ReadFile(filepath.Clean(kp)) //nolint:gosec // explicit operator CLI file path
			if err != nil {
				return err
			}
			var parsed lattice.KeyRing
			if err := json.Unmarshal(rawKR, &parsed); err != nil {
				return err
			}
			kr = &parsed
		}
		zipBytes, man, err := app.ExportScopedBrainZip(ctx, a.space, kr)
		if err != nil {
			return err
		}
		out := strings.TrimSpace(a.outPath)
		if out == "" {
			out = fmt.Sprintf("%s-handoff.zip", a.space)
		}
		if err := os.WriteFile(filepath.Clean(out), zipBytes, 0o600); err != nil { //nolint:gosec // explicit operator CLI output path
			return err
		}
		return printJSON(map[string]any{"ok": true, "file": out, "bytes": len(zipBytes), "manifest": man})
	case "import":
		rawZip, err := os.ReadFile(filepath.Clean(strings.TrimSpace(a.zipPath))) //nolint:gosec // explicit operator CLI file path
		if err != nil {
			return err
		}
		res, err := app.ImportScopedBrainZip(ctx, rawZip, a.space, a.issuerPub)
		if err != nil {
			return err
		}
		return printJSON(res)
	default:
		return fmt.Errorf("unknown brain-pack subcommand %q (expected keyring|rotate-epoch|export|verify|import)", sub)
	}
}

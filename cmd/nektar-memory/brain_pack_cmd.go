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

	"github.com/kryptokrates/nektar-memory/internal/service"
)

func cmdBrainPack(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Println("Usage: nektar-memory keyring <keyring|rotate-epoch> [flags]")
		return nil
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	var g globalFlags
	fs := flag.NewFlagSet("keyring "+sub, flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	space := fs.String("space", "personal", "Memory Space name")
	domains := fs.String("domains", "", "Comma-separated topic Domains to unlock (default: default)")
	publicOnly := fs.Bool("public-only", false, "Mint Clearance KeyRing for Public Access Level only (omit Context)")
	minEpoch := fs.Uint64("min-epoch", 0, "Minimum GGM epoch")
	maxEpoch := fs.Uint64("max-epoch", 0, "Maximum GGM epoch")
	outPath := fs.String("out", "", "Output file path")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	switch sub {
	case "rotate-epoch":
		ep, err := app.RotateSpaceEpoch(*space)
		if err != nil {
			return err
		}
		return printJSON(map[string]any{"ok": true, "space": *space, "newEpoch": ep})
	case "keyring":
		var domList []string
		for _, d := range strings.Split(*domains, ",") {
			if clean := strings.TrimSpace(d); clean != "" {
				domList = append(domList, clean)
			}
		}
		kr, err := app.IssueScopedBrainKeyRing(ctx, service.ScopedBrainKeyRingInput{
			Space: *space, AllowedDomains: domList, PublicOnly: *publicOnly, MinEpoch: *minEpoch, MaxEpoch: *maxEpoch,
		})
		if err != nil {
			return err
		}
		if out := strings.TrimSpace(*outPath); out != "" {
			raw, _ := json.MarshalIndent(kr, "", "  ")
			if err := os.WriteFile(filepath.Clean(out), raw, 0o600); err != nil { //nolint:gosec // explicit operator CLI output path
				return err
			}
		}
		return printJSON(kr)
	default:
		return fmt.Errorf("unknown keyring subcommand %q (expected keyring|rotate-epoch)", sub)
	}
}

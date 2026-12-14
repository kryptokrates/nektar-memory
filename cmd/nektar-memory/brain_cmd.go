package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/kryptokrates/nektar-memory/internal/ilang"
	"github.com/kryptokrates/nektar-memory/internal/mdsync"
)

func cmdBrain(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: nektar-memory brain <init|check|boot|handoff|export-git|import-git> [flags]")
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch sub {
	case "init":
		return cmdBrainInit(rest)
	case "check":
		return cmdBrainCheck(rest)
	case "boot":
		return cmdBrainBoot(rest)
	case "handoff":
		return cmdBrainHandoff(rest)
	case "export-git":
		return cmdBrainExportGit(rest)
	case "import-git":
		return cmdBrainImportGit(rest)
	default:
		return fmt.Errorf("unknown brain subcommand %q (expected init|check|boot|handoff|export-git|import-git)", sub)
	}
}

func cmdBrainInit(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("brain init", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	dir := fs.String("dir", ".", "Target directory for Mem-Forever compatible brain")
	space := fs.String("space", "", "Space name (derived from folder if empty)")
	branch := fs.String("branch", "main", "Branch name")
	owner := fs.String("owner", "", "Owner display name for soul/soul.md")
	agent := fs.String("agent", "", "Agent display name for soul/agent.md")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	res, err := app.InitAndSyncBrain(ctx, *dir, *space, *branch, mdsync.BrainInitOptions{
		OwnerName: *owner,
		AgentName: *agent,
	})
	if err != nil {
		return err
	}
	return printJSON(res)
}

func cmdBrainCheck(args []string) error {
	fs := flag.NewFlagSet("brain check", flag.ContinueOnError)
	dir := fs.String("dir", ".", "Brain directory to validate offline")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rep, err := mdsync.CheckBrainDir(*dir)
	if err != nil {
		return err
	}
	if err := printJSON(rep); err != nil {
		return err
	}
	if !rep.OK {
		return errors.New("brain check reported errors")
	}
	return nil
}

func cmdBrainBoot(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("brain boot", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	space := fs.String("space", "", "Space name")
	maxBytes := fs.Int("max-bytes", 1800, "Max byte budget (~400 tokens default)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	pkt, err := app.BuildSessionBootPacket(ctx, *space, *maxBytes)
	if err != nil {
		return err
	}
	return printJSON(pkt)
}

func cmdBrainHandoff(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("brain handoff", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	space := fs.String("space", "", "Space name")
	branch := fs.String("branch", "main", "Branch name")
	filePath := fs.String("file", "handoff/CURRENT.md", "Candidate handoff Markdown file")
	acceptOwner := fs.Bool("accept-for-owner", false, "Explicitly accept a for_owner review")
	anchor := fs.Bool("anchor", false, "Anchor handoff milestone on BSV immediately")
	if err := fs.Parse(args); err != nil {
		return err
	}
	raw, err := os.ReadFile(*filePath)
	if err != nil {
		return err
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	res, err := app.ReviewAndCommitHandoff(ctx, "cli", *space, *branch, string(raw), *acceptOwner, *anchor)
	if err != nil {
		return err
	}
	return printJSON(res)
}

func cmdBrainExportGit(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("brain export-git", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	space := fs.String("space", "", "Space name (required)")
	branch := fs.String("branch", "main", "Branch name")
	outDir := fs.String("out", "", "Target directory for pure-Go standard .git workspace (required)")
	includePrivate := fs.Bool("include-private", false, "Include Private L25 notes (still never plaintext [!LOCK] secrets)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*space) == "" || strings.TrimSpace(*outDir) == "" {
		return errors.New("brain export-git requires -space and -out")
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	res, err := app.ExportGitBrain(ctx, *space, *branch, *outDir, "owner", *includePrivate)
	if err != nil {
		return err
	}
	return printJSON(res)
}

func cmdBrainImportGit(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("brain import-git", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	dir := fs.String("dir", ".", "Existing Mem-Forever Git brain folder")
	space := fs.String("space", "", "Target Space name")
	branch := fs.String("branch", "main", "Branch name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	res, err := app.ImportGitBrain(ctx, *dir, *space, *branch)
	if err != nil {
		return err
	}
	return printJSON(res)
}

func cmdILang(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: nektar-memory ilang <verify|validate|lookup|fv5> [flags]")
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch sub {
	case "verify":
		m, err := ilang.VerifyCanonIntegrity()
		if err != nil {
			return err
		}
		return printJSON(m)
	case "validate":
		fs := flag.NewFlagSet("ilang validate", flag.ContinueOnError)
		filePath := fs.String("file", "", "File to validate offline")
		strict := fs.Bool("strict", false, "Strict validation mode")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if strings.TrimSpace(*filePath) == "" {
			return errors.New("ilang validate requires -file")
		}
		raw, err := os.ReadFile(*filePath)
		if err != nil {
			return err
		}
		vr, err := ilang.Validate(string(raw), *strict)
		if err != nil {
			return err
		}
		if err := printJSON(vr); err != nil {
			return err
		}
		if !vr.OK {
			return errors.New("ilang validation failed")
		}
		return nil
	case "lookup":
		fs := flag.NewFlagSet("ilang lookup", flag.ContinueOnError)
		q := fs.String("q", "", "Verb, modifier, entity, or meaning query")
		limit := fs.Int("limit", 15, "Max results")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		hits, err := ilang.LookupTerm(*q, *limit)
		if err != nil {
			return err
		}
		return printJSON(map[string]any{"count": len(hits), "entries": hits})
	case "fv5":
		fs := flag.NewFlagSet("ilang fv5", flag.ContinueOnError)
		vecJSON := fs.String("vector", "", "JSON object with 11 dimensions (int,cap,csq,rel,cer,aut,rev,evd,sov,ine,ext)")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		var vec map[string]float64
		if err := json.Unmarshal([]byte(*vecJSON), &vec); err != nil {
			return fmt.Errorf("parse -vector JSON: %w", err)
		}
		return printJSON(ilang.EvalFV5Traced(vec))
	default:
		return fmt.Errorf("unknown ilang subcommand %q (expected verify|validate|lookup|fv5)", sub)
	}
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/memengine"

	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/extract"
	"github.com/kryptokrates/nektar-memory/internal/gitremote"
	"github.com/kryptokrates/nektar-memory/internal/ilang"
	"github.com/kryptokrates/nektar-memory/internal/mdsync"
)

func cmdBrain(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: nektar-memory brain <init|check|boot|handoff|sign-handoff|handoff-close|turn-sync|import|remote-check|pre-push-check|export-git|import-git> [flags]")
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
	case "sign-handoff":
		return cmdBrainSignHandoff(rest)
	case "handoff-close":
		return cmdBrainHandoffClose(rest)
	case "turn-sync":
		return cmdBrainTurnSync(rest)
	case "import":
		return cmdBrainQuarantineImport(rest)
	case "remote-check":
		return cmdBrainRemoteCheck(rest)
	case "pre-push-check":
		return cmdBrainPrePushCheck(rest)
	case "install-push-guard":
		return cmdBrainInstallPushGuard(rest)
	case "export-git":
		return cmdBrainExportGit(rest)
	case "import-git":
		return cmdBrainImportGit(rest)
	default:
		return fmt.Errorf("unknown brain subcommand %q", sub)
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
	overlay := fs.Bool("overlay", false, "Overlay partial blocks onto existing handoff/CURRENT.md by identifier")
	outPath := fs.String("out", "", "Optional output file for merged --overlay candidate")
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
	res, err := app.ReviewAndCommitHandoffExt(ctx, "cli", *space, *branch, string(raw), *overlay, *acceptOwner, *anchor)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*outPath) != "" && res.Review != nil && res.Review.MergedMarkdown != "" {
		_ = os.WriteFile(*outPath, []byte(res.Review.MergedMarkdown), 0o600)
	}
	return printJSON(res)
}

func cmdBrainSignHandoff(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("brain sign-handoff", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	space := fs.String("space", "", "Space name")
	branch := fs.String("branch", "main", "Branch name")
	filePath := fs.String("file", "", "Optional local handoff/CURRENT.md or soul/soul.md file to sign and update in place")
	scope := fs.String("scope", "", "Optional task scope tags (e.g. deploy,db)")
	ttlHours := fs.Int("ttl-hours", 168, "Signature freshness window in hours (default 168 = 7d)")
	anchor := fs.Bool("anchor", false, "Anchor immediately")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var md string
	if strings.TrimSpace(*filePath) != "" {
		b, err := os.ReadFile(*filePath)
		if err != nil {
			return err
		}
		md = string(b)
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	res, err := app.SignAndCommitHandoff(ctx, *space, *branch, md, *scope, time.Duration(*ttlHours)*time.Hour, *anchor)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*filePath) != "" && res.SignedMD != "" {
		_ = os.WriteFile(*filePath, []byte(res.SignedMD), 0o600)
	}
	return printJSON(res)
}

func cmdBrainHandoffClose(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("brain handoff-close", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	space := fs.String("space", "", "Space name")
	branch := fs.String("branch", "main", "Branch name")
	slug := fs.String("slug", "", "Archive filename slug")
	nextTask := fs.String("task", "", "Initial next task for fresh CURRENT.md")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	res, err := app.CloseAndArchiveHandoff(ctx, *space, *branch, *slug, *nextTask)
	if err != nil {
		return err
	}
	return printJSON(res)
}

func cmdBrainTurnSync(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("brain turn-sync", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	dir := fs.String("dir", "", "Optional local brain directory (appends verbatim turn to log/YYYY-MM-DD.md)")
	space := fs.String("space", "", "Target Space name (derived from -dir if omitted)")
	branch := fs.String("branch", "main", "Branch name")
	role := fs.String("role", "owner", "Speaker role: owner | agent")
	kind := fs.String("kind", "turn", "Entry kind: turn | decision | lesson | note | memory_write")
	client := fs.String("client", "hermes", "Client identifier for access log")
	textFlag := fs.String("text", "", "Verbatim text (reads stdin when empty or '-')")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rawText := strings.TrimSpace(*textFlag)
	if rawText == "" || rawText == "-" {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 256<<10))
		if err != nil {
			return fmt.Errorf("brain turn-sync: read stdin: %w", err)
		}
		rawText = strings.TrimSpace(string(b))
	}
	if rawText == "" {
		return printJSON(map[string]any{"ok": true, "skipped": "empty"})
	}
	targetSpace := strings.TrimSpace(*space)
	if targetSpace == "" && strings.TrimSpace(*dir) != "" {
		targetSpace = mdsync.DeriveProjectMemoryName(*dir)
	}
	if targetSpace == "" {
		targetSpace = memengine.PersonalSpace
	}

	now := time.Now().UTC()
	logRel := fmt.Sprintf("log/%s.md", now.Format("2006-01-02"))
	speaker := strings.ToLower(strings.TrimSpace(*role))
	if speaker == "" {
		speaker = "owner"
	}
	k := strings.ToLower(strings.TrimSpace(*kind))
	if k == "" {
		k = "turn"
	}
	normalizedText := strings.ReplaceAll(rawText, "\r\n", "\n")
	maskedText, maskedSecrets := doors.MaskKeyTokensForLog(normalizedText)
	logEntry := fmt.Sprintf("- `%s` [%s/%s] %s\n", now.Format("15:04:05Z"), speaker, k, maskedText)

	if d := strings.TrimSpace(*dir); d != "" {
		logAbs := filepath.Join(d, filepath.FromSlash(logRel))
		if err := os.MkdirAll(filepath.Dir(logAbs), 0o700); err != nil {
			return fmt.Errorf("brain turn-sync: mkdir log: %w", err)
		}
		f, err := os.OpenFile(logAbs, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return fmt.Errorf("brain turn-sync: open log: %w", err)
		}
		_, wErr := f.WriteString(logEntry)
		cErr := f.Close()
		if wErr != nil {
			return wErr
		}
		if cErr != nil {
			return cErr
		}
	}

	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	// Persist verbatim log line encrypted at Locked CLKA Level 80 (never leaked to external agents or shareable clones).
	logRes, err := app.Remember(ctx, strings.TrimSpace(*client), memengine.RememberInput{
		Shard:         targetSpace,
		Branch:        *branch,
		Path:          logRel,
		Text:          strings.TrimSpace(logEntry),
		CommitMessage: fmt.Sprintf("log(%s/%s): %s", speaker, k, now.Format("15:04:05Z")),
		Level:         memengine.LockedNoteLevel,
		Class:         "log",
	})
	if err != nil {
		return err
	}

	// For owner turns, extract explicit zero-LLM directives (e.g. "remember that...", "always...", "never...").
	var captured []map[string]any
	if speaker == "owner" && k == "turn" {
		directives := extract.ExtractDirectives(maskedText, targetSpace)
		for _, d := range directives {
			lvl := d.Level
			if lvl <= 0 {
				lvl = memengine.DefaultPrivateNoteLevel
			}
			dSpace := targetSpace
			if d.Space != "" && d.Space != extract.PersonalSpace {
				dSpace = d.Space
			}
			dRes, dErr := app.Remember(ctx, strings.TrimSpace(*client), memengine.RememberInput{
				Shard:         dSpace,
				Branch:        *branch,
				Path:          "memory/directives.md",
				Text:          d.Text,
				CommitMessage: fmt.Sprintf("directive(%s): auto-capture", d.Kind),
				Level:         lvl,
				Class:         d.Class,
			})
			if dErr == nil && dRes != nil {
				captured = append(captured, map[string]any{
					"space":  dSpace,
					"seq":    dRes.Seq,
					"kind":   d.Kind,
					"locked": d.Locked,
				})
			}
		}
	}

	return printJSON(map[string]any{
		"ok":                 true,
		"space":              targetSpace,
		"logPath":            logRel,
		"logSeq":             logRes.Seq,
		"maskedSecrets":      maskedSecrets,
		"directivesCaptured": len(captured),
		"directives":         captured,
	})
}

func cmdBrainQuarantineImport(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("brain import", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	src := fs.String("src", "", "Source file or directory to quarantine-import (required)")
	from := fs.String("from", "", "External brain source label (required)")
	space := fs.String("space", "", "Target Space name")
	branch := fs.String("branch", "main", "Branch name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*src) == "" || strings.TrimSpace(*from) == "" {
		return errors.New("brain import requires -src <path> and -from <name>")
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	res, err := app.ImportQuarantinedBrain(ctx, *src, *from, *space, *branch)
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

func cmdBrainRemoteCheck(args []string) error {
	fs := flag.NewFlagSet("brain remote-check", flag.ContinueOnError)
	dir := fs.String("dir", ".", "Local Git brain repository directory")
	remote := fs.String("remote", "origin", "Git remote name")
	remoteURL := fs.String("url", "", "Optional explicit remote URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rep, err := gitremote.CheckRemoteVisibility(context.Background(), nil, *dir, *remote, *remoteURL)
	if rep != nil {
		_ = printJSON(rep)
	}
	return err
}

func cmdBrainPrePushCheck(args []string) error {
	fs := flag.NewFlagSet("brain pre-push-check", flag.ContinueOnError)
	dir := fs.String("dir", ".", "Local Git brain repository directory")
	remote := fs.String("remote", "origin", "Git remote name")
	remoteURL := fs.String("url", "", "Optional explicit remote URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var stdin *os.File
	if fi, err := os.Stdin.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) == 0 {
		stdin = os.Stdin
	}
	rep, err := gitremote.PrePushCheckRepo(context.Background(), nil, *dir, *remote, *remoteURL, stdin)
	if rep != nil {
		_ = printJSON(rep)
	}
	return err
}

func cmdBrainInstallPushGuard(args []string) error {
	fs := flag.NewFlagSet("brain install-push-guard", flag.ContinueOnError)
	dir := fs.String("dir", ".", "Local Git brain repository directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	hookPath, err := gitremote.InstallPrePushGuardHook(*dir, "")
	if err != nil {
		return err
	}
	return printJSON(map[string]any{"ok": true, "hookPath": hookPath})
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

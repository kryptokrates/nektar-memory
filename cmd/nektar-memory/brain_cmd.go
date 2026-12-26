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

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/memengine"

	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/extract"
	"github.com/kryptokrates/nektar-memory/internal/gitremote"
	"github.com/kryptokrates/nektar-memory/internal/ilang"
	"github.com/kryptokrates/nektar-memory/internal/mdsync"
)

func cmdBrain(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: nektar-memory <init|check|consolidate|boot|paste|handoff|sign-handoff|handoff-close|confirm-exclude|turn-sync|import|remote-check|pre-push-check|export-git|import-git> [flags]")
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch sub {
	case "init":
		return cmdBrainInit(rest)
	case "check":
		return cmdBrainCheck(rest)
	case "consolidate":
		return cmdBrainConsolidate(rest)
	case "boot":
		return cmdBrainBoot(rest)
	case "paste":
		return cmdBrainPaste(rest)
	case "handoff":
		return cmdBrainHandoff(rest)
	case "sign-handoff":
		return cmdBrainSignHandoff(rest)
	case "handoff-close":
		return cmdBrainHandoffClose(rest)
	case "confirm-exclude":
		return cmdBrainConfirmExclude(rest)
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
	dir := fs.String("dir", ".", "Target directory for Mem-Forever compatible memory")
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
	var g globalFlags
	fs := flag.NewFlagSet("brain check", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	dir := fs.String("dir", ".", "Memory directory to validate offline")
	space := fs.String("space", "", "Optional Space/vault name to include bsecret:// doors in constant-edge check")
	strict := fs.Bool("strict", false, "Fail on 30d/90d non-owner decay, broken constant edges, or expired stale_after files")
	syncGap := fs.Bool("sync-gap", false, "Run non-destructive v3.4 local-first remote cross-check (git fetch, never pull)")
	remote := fs.String("remote", "", "Optional remote name for -sync-gap (defaults to origin)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var knownDoors map[string]bool
	if strings.TrimSpace(*space) != "" || strings.TrimSpace(g.dataDir) != "" {
		if app, aErr := openApp(context.Background(), g); aErr == nil {
			targetVault := strings.TrimSpace(*space)
			if targetVault == "" {
				targetVault = mdsync.DeriveProjectMemoryName(*dir)
			}
			dm := doors.NewManager(app.DB, app.Port, bstack.NewGroupRegistry())
			if st := dm.Status(targetVault); st != nil && len(st.Doors) > 0 {
				knownDoors = make(map[string]bool, len(st.Doors))
				for k := range st.Doors {
					knownDoors[k] = true
				}
			}
			_ = app.Close()
		}
	}
	rep, err := mdsync.CheckBrainDirExt(*dir, *strict, knownDoors)
	if err != nil {
		return err
	}
	if *syncGap {
		if gap, gErr := mdsync.CheckGitSyncGap(context.Background(), *dir, *remote, true); gErr == nil {
			rep.SyncGap = gap
		}
	}
	if err := printJSON(rep); err != nil {
		return err
	}
	if !rep.OK {
		return errors.New("brain check reported errors")
	}
	return nil
}

func cmdBrainConsolidate(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("brain consolidate", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	dir := fs.String("dir", "", "Local Markdown memory folder to audit offline (omit to audit -space in SQLite)")
	space := fs.String("space", "", "Space name to audit (defaults to 'personal' when -dir is omitted)")
	branch := fs.String("branch", "main", "Branch name when auditing a Space")
	threshold := fs.Float64("threshold", ilang.DefaultConsolidateThreshold, "Duplicate similarity threshold (0..1)")
	strict := fs.Bool("strict", false, "Exit non-zero when duplicates, conflicts, broken wikilinks, or hygiene decays are found")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	var rep *ilang.ConsolidateReport
	if strings.TrimSpace(*dir) != "" {
		rep, err = app.ConsolidateDir(*dir, *space, *threshold)
	} else {
		rep, err = app.ConsolidateSpace(ctx, *space, *branch, *threshold)
	}
	if err != nil {
		return err
	}
	if err := printJSON(rep); err != nil {
		return err
	}
	if *strict && !rep.OK {
		return errors.New("brain consolidate found duplicates, conflicts, broken wikilinks, or hygiene issues")
	}
	return nil
}

func cmdBrainPaste(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("brain paste", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	dir := fs.String("dir", "", "Optional local memory directory containing handoff/CURRENT.md")
	space := fs.String("space", "", "Space name (derived from -dir if omitted)")
	branch := fs.String("branch", "main", "Branch name")
	lang := fs.String("lang", "auto", "Grammar card language: auto | en | zh")
	outPath := fs.String("out", "", "Optional file path to write paste bundle")
	asJSON := fs.Bool("json", false, "Emit JSON packet instead of raw paste text")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var overrideHandoff string
	targetSpace := strings.TrimSpace(*space)
	if d := strings.TrimSpace(*dir); d != "" {
		if targetSpace == "" {
			targetSpace = mdsync.DeriveProjectMemoryName(d)
		}
		if raw, rErr := os.ReadFile(filepath.Join(d, filepath.FromSlash(mdsync.BrainHandoffPath))); rErr == nil {
			overrideHandoff = string(raw)
		}
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	pkt, err := app.BuildBrainPastePacket(ctx, targetSpace, *branch, overrideHandoff, *lang)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(pkt)
	}
	if op := strings.TrimSpace(*outPath); op != "" {
		if err := os.MkdirAll(filepath.Dir(op), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(op, []byte(pkt.PasteText), 0o600); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "paste   %s: %d bytes (~%d tokens), lang=%s, doors=%d (values omitted), masked=%d\n",
			op, pkt.Bytes, pkt.ApproxTokens, pkt.Lang, pkt.DoorsCount, pkt.MaskedSecrets)
		return nil
	}
	_, err = os.Stdout.WriteString(pkt.PasteText)
	fmt.Fprintf(os.Stderr, "paste   %d bytes (~%d tokens), lang=%s, doors=%d (values omitted), masked=%d\n",
		pkt.Bytes, pkt.ApproxTokens, pkt.Lang, pkt.DoorsCount, pkt.MaskedSecrets)
	return err
}

func cmdBrainConfirmExclude(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("brain confirm-exclude", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	space := fs.String("space", "", "Target Space name")
	branch := fs.String("branch", "main", "Branch name")
	relPath := fs.String("path", "", "Optional relative Markdown path inside Space")
	localFile := fs.String("file", "", "Optional local Markdown file to promote and update in place")
	excludeID := fs.String("id", "", "Identifier of the ::EXCLUDE block to confirm (or positional arg)")
	anchor := fs.Bool("anchor", false, "Anchor immediately on BSV")
	if err := fs.Parse(args); err != nil {
		return err
	}
	id := strings.TrimSpace(*excludeID)
	if id == "" && fs.NArg() > 0 {
		id = strings.TrimSpace(fs.Arg(0))
	}
	if id == "" {
		return errors.New("brain confirm-exclude requires -id <exclude_id>")
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	res, err := app.ConfirmBrainExclude(ctx, *space, *branch, *relPath, *localFile, id, *anchor)
	if err != nil {
		return err
	}
	return printJSON(res)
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
	dir := fs.String("dir", "", "Optional local memory directory (appends verbatim turn to log/YYYY-MM-DD.md)")
	space := fs.String("space", "", "Target Space name (derived from -dir if omitted)")
	branch := fs.String("branch", "main", "Branch name")
	role := fs.String("role", "owner", "Speaker role: owner | agent")
	kind := fs.String("kind", "turn", "Entry kind: turn | decision | lesson | note | memory_write")
	client := fs.String("client", "auto", "Client identifier for access log")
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
	includePrivate := fs.Bool("include-private", false, "Include Context Access Level fragments (still never plaintext [!LOCK] secrets)")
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
	dir := fs.String("dir", ".", "Local Git memory repository directory")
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
	dir := fs.String("dir", ".", "Local Git memory repository directory")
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
	dir := fs.String("dir", ".", "Local Git memory repository directory")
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

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"

	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/gitremote"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func cmdRemoteHelper(args []string) error {
	// Standard git-remote-<scheme> invocation: argv[1] = remoteName, argv[2] = remoteURL (or argv[1] = url if only 1 arg).
	var remoteName, remoteURL string
	switch len(args) {
	case 0:
		return errors.New("usage: git-remote-nektar <remote> <nektar://space>")
	case 1:
		remoteName = "nektar"
		remoteURL = args[0]
	default:
		remoteName = args[0]
		remoteURL = args[1]
	}

	netName := strings.TrimSpace(os.Getenv("NEKTAR_NETWORK"))
	if netName == "" {
		netName = "main"
	}
	cfg := service.Config{
		DataDir:          strings.TrimSpace(os.Getenv("NEKTAR_MEMORY_DATA_DIR")),
		Network:          netName,
		WalletMode:       strings.TrimSpace(os.Getenv("NEKTAR_WALLET")),
		JudgeURL:         strings.TrimSpace(os.Getenv("NEKTAR_JUDGE_URL")),
		JudgeBearerToken: strings.TrimSpace(os.Getenv("NEKTAR_JUDGE_TOKEN")),
		RequireJudgeGate: os.Getenv("NEKTAR_REQUIRE_JUDGE_GATE") == "1",
		JudgePolicyShard: strings.TrimSpace(os.Getenv("NEKTAR_JUDGE_POLICY_SHARD")),
	}
	ctx := context.Background()
	app, err := service.Open(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	return gitremote.Run(ctx, app, remoteName, remoteURL, os.Stdin, os.Stdout, os.Stderr)
}

func cmdRemoteInstall(args []string) error {
	fs := flag.NewFlagSet("remote-install", flag.ContinueOnError)
	targetDir := fs.String("dir", "", "Target directory on PATH (defaults to directory of current nektar-memory binary)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir := strings.TrimSpace(*targetDir)
	if dir == "" {
		dir = filepath.Dir(exe)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	names := []string{"git-remote-nektar" + ext, "git-remote-nektar+http" + ext, "git-remote-nektar+https" + ext}
	installed := make([]string, 0, len(names))
	for _, name := range names {
		dst := filepath.Join(dir, name)
		if err := copyBinaryFile(exe, dst); err != nil {
			return fmt.Errorf("install %s: %w", dst, err)
		}
		installed = append(installed, dst)
	}
	return printJSON(map[string]any{
		"ok":        true,
		"installed": installed,
		"usage":     "git remote add nektar nektar://my-brain && git push nektar main",
	})
}

func copyBinaryFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func cmdDoors(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: nektar-memory doors <add|import|import-dir|harvest|status|enroll-device|unlock|otp|verify|revoke-device> [flags]")
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch sub {
	case "add":
		return cmdDoorsAdd(rest)
	case "import":
		return cmdDoorsImport(rest)
	case "import-dir":
		return cmdDoorsImportDir(rest)
	case "harvest":
		return cmdDoorsHarvest(rest)
	case "status":
		return cmdDoorsStatus(rest)
	case "enroll-device":
		return cmdDoorsEnrollDevice(rest)
	case "unlock":
		return cmdDoorsUnlock(rest)
	case "otp":
		return cmdDoorsOTP(rest)
	case "verify":
		return cmdDoorsVerify(rest)
	case "revoke-device":
		return cmdDoorsRevokeDevice(rest)
	case "skip":
		var g globalFlags
		app, err := openApp(context.Background(), g)
		if err != nil {
			return err
		}
		defer func() { _ = app.Close() }()
		out, err := app.RunDoorsSkipCLI(context.Background(), rest)
		if err != nil {
			return err
		}
		return printJSON(out)
	default:
		return fmt.Errorf("unknown doors subcommand %q (expected add|import|import-dir|harvest|status|enroll-device|unlock|otp|verify|revoke-device)", sub)
	}
}

func cmdDoorsHarvest(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("doors harvest", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	vault := fs.String("vault", "brain", "Target bsecret vault name")
	dir := fs.String("dir", "", "Local Mem-Forever / Nektar brain directory to harvest (if empty, harvests committed Space notes in SQLite)")
	space := fs.String("space", "", "Space name when harvesting committed Space notes without -dir")
	branch := fs.String("branch", "main", "Branch name when harvesting committed Space notes")
	dryRun := fs.Bool("dry-run", false, "Preview secrets to harvest without writing bsecret:// or modifying files")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	if strings.TrimSpace(*dir) == "" && strings.TrimSpace(*space) != "" {
		rep, hErr := app.HarvestSpaceSecrets(ctx, *space, *branch, *dryRun)
		if hErr != nil {
			return hErr
		}
		return printJSON(rep)
	}
	root := strings.TrimSpace(*dir)
	if root == "" {
		root = "."
	}
	mgr := doors.NewManager(app.DB, app.Port, bstack.NewGroupRegistry())
	rep, err := doors.HarvestWorkspaceSecrets(ctx, mgr, *vault, root, fs.Args(), *dryRun)
	if err != nil {
		return err
	}
	return printJSON(rep)
}

func cmdDoorsImportDir(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("doors import-dir", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	vault := fs.String("vault", "brain", "Target bsecret vault name")
	dir := fs.String("dir", "", "Directory containing .env / SSH key files to seal into bsecret://")
	scope := fs.String("scope", "", "Optional comma-separated scope tags")
	dryRun := fs.Bool("dry-run", false, "Preview secrets without sealing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	srcDir := strings.TrimSpace(*dir)
	if srcDir == "" && fs.NArg() > 0 {
		srcDir = strings.TrimSpace(fs.Arg(0))
	}
	if srcDir == "" {
		return errors.New("doors import-dir requires -dir <path>")
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	mgr := doors.NewManager(app.DB, app.Port, bstack.NewGroupRegistry())
	rep, err := doors.ImportSecretsDir(ctx, mgr, *vault, srcDir, core.SplitScopeTags(*scope), *dryRun)
	if err != nil {
		return err
	}
	return printJSON(rep)
}

func cmdDoorsAdd(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("doors add", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	vault := fs.String("vault", "brain", "Target bsecret vault name")
	name := fs.String("name", "", "Door identifier (e.g. PROD_DB)")
	doorTarget := fs.String("door", "", "Human target description (e.g. postgres://prod)")
	kind := fs.String("kind", "token", "Door credential kind (token|password|ssh_key|root|sudo|payment|dns|registrar|...)")
	val := fs.String("value", "", "Plaintext secret value to seal into bsecret:// (zeroed in RAM after seal)")
	scope := fs.String("scope", "", "Comma-separated Just-in-Time task scopes (e.g. deploy,db)")
	top := fs.Bool("top", false, "Mark as crown-jewel Top Door (always requires attended operator approval or OTP)")
	grant := fs.String("grant", "", "Grant mode (standing|once)")
	verifyCmd := fs.String("verify", "", "Optional operator health-check command reading $LEDGER_VALUE")
	recoverHint := fs.String("recover", "", "Optional recovery hint")
	why := fs.String("why", "", "Reason/purpose annotation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	doorName := strings.TrimSpace(*name)
	if doorName == "" && fs.NArg() > 0 {
		doorName = strings.TrimSpace(fs.Arg(0))
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	mgr := doors.NewManager(app.DB, app.Port, bstack.NewGroupRegistry())
	valBytes := []byte(*val)
	defer core.ZeroBytes(valBytes)
	entry, err := mgr.AddDoor(ctx, doors.AddDoorInput{
		Vault:       *vault,
		Name:        doorName,
		Door:        *doorTarget,
		Kind:        *kind,
		Value:       valBytes,
		Scope:       core.SplitScopeTags(*scope),
		Top:         *top,
		GrantMode:   *grant,
		VerifyCmd:   *verifyCmd,
		RecoverHint: *recoverHint,
		Why:         *why,
	})
	if err != nil {
		return err
	}
	return printJSON(map[string]any{"ok": true, "door": entry})
}

func cmdDoorsImport(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("doors import", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	vault := fs.String("vault", "brain", "Target bsecret vault name")
	fileFlag := fs.String("file", "", "Path to env/ledger.env file (or positional argument)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	src := strings.TrimSpace(*fileFlag)
	if src == "" && fs.NArg() > 0 {
		src = strings.TrimSpace(fs.Arg(0))
	}
	if src == "" {
		src = "env/ledger.env"
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	mgr := doors.NewManager(app.DB, app.Port, bstack.NewGroupRegistry())
	rep, err := mgr.ImportLedgerEnv(ctx, *vault, raw)
	if err != nil {
		return err
	}
	return printJSON(rep)
}

func cmdDoorsStatus(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("doors status", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	vault := fs.String("vault", "brain", "Target bsecret vault name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	mgr := doors.NewManager(app.DB, app.Port, bstack.NewGroupRegistry())
	return printJSON(mgr.Status(*vault))
}

func cmdDoorsEnrollDevice(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("doors enroll-device", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	vault := fs.String("vault", "brain", "Target bsecret vault name")
	pub := fs.String("pub", "", "Compressed 66-hex BRC-100 device public key (required)")
	label := fs.String("label", "", "Human label (e.g. work-laptop)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	mgr := doors.NewManager(app.DB, app.Port, bstack.NewGroupRegistry())
	st, err := mgr.EnrollDevice(*vault, *pub, *label)
	if err != nil {
		return err
	}
	return printJSON(st)
}

func cmdDoorsUnlock(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("doors unlock", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	space := fs.String("space", "brain", "Memory Space containing handoff/CURRENT.md")
	branch := fs.String("branch", "main", "Space branch")
	vault := fs.String("vault", "brain", "Target bsecret vault name")
	name := fs.String("name", "", "Door secret name (or positional argument)")
	callerPub := fs.String("pub", "", "Optional caller device pubkey (defaults to local owner identity)")
	scope := fs.String("scope", "", "Optional comma-separated requested task scopes")
	code := fs.String("code", "", "Optional single-use Owner OTP ticket (nktotp1.*)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	doorName := strings.TrimSpace(*name)
	if doorName == "" && fs.NArg() > 0 {
		doorName = strings.TrimSpace(fs.Arg(0))
	}
	if doorName == "" {
		return errors.New("doors unlock requires -name <door>")
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	res, err := app.UnlockDoorGoverned(ctx, service.GovernedDoorUnlockRequest{
		Space:          *space,
		Branch:         *branch,
		Vault:          *vault,
		DoorName:       doorName,
		CallerPubHex:   *callerPub,
		RequestedScope: core.SplitScopeTags(*scope),
		ApprovalTicket: *code,
		ClientID:       "cli:doors-unlock",
	})
	if err != nil {
		if res != nil {
			_ = printJSON(res)
		}
		return err
	}
	return printJSON(res)
}

func cmdDoorsOTP(args []string) error {
	if len(args) > 0 && strings.EqualFold(strings.TrimSpace(args[0]), "issue") {
		args = args[1:]
	}
	var g globalFlags
	fs := flag.NewFlagSet("doors otp", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	space := fs.String("space", "brain", "Memory Space")
	vault := fs.String("vault", "brain", "Target bsecret vault name")
	name := fs.String("name", "", "Top Door identifier")
	minutes := fs.Int("minutes", 15, "Single-use OTP validity window in minutes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	doorName := strings.TrimSpace(*name)
	if doorName == "" && fs.NArg() > 0 {
		doorName = strings.TrimSpace(fs.Arg(0))
	}
	if doorName == "" {
		return errors.New("doors otp issue requires -name <door>")
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	ticket, expUnix, err := app.IssueDoorOTP(ctx, *space, *vault, doorName, time.Duration(*minutes)*time.Minute)
	if err != nil {
		return err
	}
	return printJSON(map[string]any{
		"ok":        true,
		"space":     *space,
		"vault":     *vault,
		"door":      core.NormalizeDoorIdentifier(doorName),
		"ticket":    ticket,
		"expiresAt": expUnix,
	})
}

func cmdDoorsVerify(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("doors verify", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	vault := fs.String("vault", "brain", "Target bsecret vault name")
	name := fs.String("name", "", "Specific door name or 'all' (defaults to positional arg or 'all')")
	timeoutSec := fs.Int("timeout", 15, "Per-command timeout in seconds")
	if err := fs.Parse(args); err != nil {
		return err
	}
	target := strings.TrimSpace(*name)
	if target == "" && fs.NArg() > 0 {
		target = strings.TrimSpace(fs.Arg(0))
	}
	if target == "" {
		target = "all"
	}

	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	mgr := doors.NewManager(app.DB, app.Port, bstack.NewGroupRegistry())
	st := mgr.Status(*vault)

	keys := make([]string, 0, len(st.Doors))
	for k := range st.Doors {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	type probeItem struct {
		Door   string `json:"door"`
		Status string `json:"status"`
		Error  string `json:"error,omitempty"`
	}
	var results []probeItem
	for _, k := range keys {
		de := st.Doors[k]
		if !strings.EqualFold(target, "all") && !strings.EqualFold(core.NormalizeDoorIdentifier(target), de.Name) {
			continue
		}
		if strings.TrimSpace(de.VerifyCmd) == "" {
			results = append(results, probeItem{Door: de.Name, Status: "skipped_no_verify_cmd"})
			continue
		}
		secretBytes, _, uErr := mgr.UnlockDoor(ctx, *vault, de.Name, "")
		if uErr != nil {
			results = append(results, probeItem{Door: de.Name, Status: "unlock_error", Error: uErr.Error()})
			continue
		}
		pCtx, cancel := context.WithTimeout(ctx, time.Duration(*timeoutSec)*time.Second)
		var cmd *exec.Cmd
		if runtime.GOOS == "windows" {
			cmd = exec.CommandContext(pCtx, "cmd.exe", "/C", de.VerifyCmd) // #nosec G204 -- operator-authored door health probe in terminal CLI only
		} else {
			cmd = exec.CommandContext(pCtx, "sh", "-c", de.VerifyCmd) // #nosec G204 -- operator-authored door health probe in terminal CLI only
		}
		cmd.Env = append(os.Environ(), "LEDGER_VALUE="+string(secretBytes))
		core.ZeroBytes(secretBytes)
		rErr := cmd.Run()
		cancel()
		if rErr != nil {
			results = append(results, probeItem{Door: de.Name, Status: "failed", Error: rErr.Error()})
			continue
		}
		_ = mgr.RecordDoorVerified(*vault, de.Name, time.Now().Unix())
		results = append(results, probeItem{Door: de.Name, Status: "verified"})
	}
	return printJSON(map[string]any{
		"ok":      true,
		"vault":   *vault,
		"results": results,
	})
}

func cmdDoorsRevokeDevice(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("doors revoke-device", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	vault := fs.String("vault", "brain", "Target bsecret vault name")
	pub := fs.String("pub", "", "Compressed 66-hex device pubkey to revoke (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()
	mgr := doors.NewManager(app.DB, app.Port, bstack.NewGroupRegistry())
	st, err := mgr.RevokeDevice(*vault, *pub)
	if err != nil {
		return err
	}
	return printJSON(st)
}

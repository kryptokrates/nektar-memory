package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/kryptokrates/nektar-core/bstack"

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
		return errors.New("usage: nektar-memory doors <import|status|enroll-device|unlock|revoke-device> [flags]")
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch sub {
	case "import":
		return cmdDoorsImport(rest)
	case "status":
		return cmdDoorsStatus(rest)
	case "enroll-device":
		return cmdDoorsEnrollDevice(rest)
	case "unlock":
		return cmdDoorsUnlock(rest)
	case "revoke-device":
		return cmdDoorsRevokeDevice(rest)
	default:
		return fmt.Errorf("unknown doors subcommand %q (expected import|status|enroll-device|unlock|revoke-device)", sub)
	}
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
	vault := fs.String("vault", "brain", "Target bsecret vault name")
	name := fs.String("name", "", "Door secret name (or positional argument)")
	callerPub := fs.String("pub", "", "Optional caller device pubkey (defaults to local owner identity)")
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
	mgr := doors.NewManager(app.DB, app.Port, bstack.NewGroupRegistry())
	val, meta, err := mgr.UnlockDoor(ctx, *vault, doorName, *callerPub)
	if err != nil {
		return err
	}
	return printJSON(map[string]any{
		"door":  meta,
		"value": string(val),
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

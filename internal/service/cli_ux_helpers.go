package service

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/ingest"
	"github.com/kryptokrates/nektar-memory/internal/materialize"
)

// CLIRecallRequest configures `nektar-memory ask` and `nektar-memory recall` CLI flags.
type CLIRecallRequest struct {
	Query, Space, Domain, Branch, AtCommit, Since, Until, ViewAs string
	Limit                                                        int
	Explain, IncludeLocked, IncludeGraph, IncludeSessions        bool
	IncludeDiscarded                                             bool
}

func (a *App) RunAskOrRecallCLI(ctx context.Context, req CLIRecallRequest) (any, error) {
	if va := strings.TrimSpace(req.ViewAs); va != "" {
		vk, cid, cr := "agent", va, ""
		low := strings.ToLower(va)
		switch {
		case low == "owner" || low == "you":
			vk, cid = "owner", ""
		case low == "untrusted" || low == "web" || low == "dm":
			vk, cid = "untrusted", ""
		case strings.HasPrefix(low, "keyring:"):
			vk, cid, cr = "keyring", "", strings.TrimSpace(va[len("keyring:"):])
		}
		return a.SimulateView(ctx, ViewAsRequest{
			Space: req.Space, ViewerKind: vk, ClientID: cid, ClearanceRoot: cr,
			Query: req.Query, Domain: req.Domain, Limit: req.Limit,
		})
	}
	now := time.Now()
	sinceTS, okS := fragstore.ParseFlexibleTimeBound(req.Since, now)
	if !okS {
		return nil, fmt.Errorf("invalid -since bound %q", req.Since)
	}
	untilTS, okU := fragstore.ParseFlexibleTimeBound(req.Until, now)
	if !okU {
		return nil, fmt.Errorf("invalid -until bound %q", req.Until)
	}
	opts := RecallOptions{
		ClientID: "cli", Space: req.Space, Domain: req.Domain, Query: req.Query,
		Branch: req.Branch, AtCommit: req.AtCommit, Limit: req.Limit,
		SinceUnix: sinceTS, UntilUnix: untilTS, Explain: req.Explain,
		AllowUnanchoredDraft: true, IncludeLocked: req.IncludeLocked,
		IncludeGraph: req.IncludeGraph, IncludeSessions: req.IncludeSessions,
		IncludeDiscarded: req.IncludeDiscarded, OwnerView: true,
	}
	if req.Explain {
		return a.RecallDetailed(ctx, opts)
	}
	return a.Recall(ctx, opts)
}

type CLIRememberRequest struct {
	Space, Domain, Branch, RelPath, Msg, Text string
	Public, Locked, Anchor, DryRun            bool
}

type CLIIngestRequest struct {
	Src, Space, Branch        string
	DryRun, Public, Authority bool
}

func (a *App) RunRememberCLI(ctx context.Context, req CLIRememberRequest) (any, error) {
	in := memengine.RememberInput{
		Shard: req.Space, Domain: strings.TrimSpace(req.Domain), Branch: req.Branch, Path: req.RelPath,
		Text: req.Text, CommitMessage: req.Msg, Public: req.Public,
		Level: memengine.ResolveUserNoteLevel(0, req.Public, "", req.Locked), AutoAnchor: req.Anchor,
	}
	if req.DryRun {
		return a.PreviewRemember(ctx, "cli", in)
	}
	return a.Remember(ctx, "cli", in)
}

func (a *App) RunIngestCLI(ctx context.Context, req CLIIngestRequest) (any, error) {
	res, err := a.Ingest(ctx, ingest.Request{Source: req.Src, Repo: req.Space, Branch: req.Branch, DryRun: req.DryRun, Public: req.Public})
	if err != nil {
		return nil, err
	}
	if req.Authority && !req.DryRun && a.DB != nil && res != nil {
		sp := firstNonEmptyStr(res.Repo, req.Space, memengine.PersonalSpace)
		if recs, lErr := a.DB.ListFragments(sp); lErr == nil {
			for _, r := range recs {
				if !r.Forgotten && r.Level < memengine.LockedNoteLevel && r.Class != materialize.DocSpineClass && r.Class != "retraction" && (res.HeadCommit == "" || r.CommitHash == res.HeadCommit) {
					_, _ = a.SetFragmentAuthority(ctx, "owner", sp, r.Seq, true)
				}
			}
		}
	}
	return res, nil
}

func (a *App) RunDoorsSkipCLI(ctx context.Context, args []string) (any, error) {
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, rest = strings.ToLower(strings.TrimSpace(args[0])), args[1:]
	}
	fs := flag.NewFlagSet("doors skip "+sub, flag.ContinueOnError)
	space := fs.String("space", memengine.PersonalSpace, "Target Space")
	domain := fs.String("domain", "default", "Fragment lattice domain")
	kind := fs.String("kind", doors.SkipMatchValueSHA256, "Match kind: value_sha256 | literal_prefix")
	label := fs.String("label", "", "Optional note")
	if err := fs.Parse(rest); err != nil {
		return nil, err
	}
	dm := doors.NewManager(a.DB, a.Port, bstack.NewGroupRegistry())
	switch sub {
	case "list":
		return map[string]any{"ok": true, "space": *space, "rules": dm.ListSkipRules(ctx, *space)}, nil
	case "add":
		if fs.NArg() == 0 {
			return nil, errors.New("usage: nektar-memory doors skip add [-space S] [-domain D] [-kind value_sha256|literal_prefix] <value>")
		}
		val := strings.TrimSpace(fs.Arg(0))
		sr := doors.SkipRule{Space: *space, Domain: *domain, MatchKind: *kind, Label: *label}
		if strings.EqualFold(*kind, doors.SkipMatchLiteralPrefix) {
			sr.MatchValue = val
			val = ""
		}
		r, err := dm.AddSkipRule(ctx, sr, val)
		return map[string]any{"ok": err == nil, "rule": r}, err
	case "remove", "rm", "delete":
		if fs.NArg() == 0 {
			return nil, errors.New("usage: nektar-memory doors skip remove [-space S] [-domain D] [-kind value_sha256|literal_prefix] <matchValue>")
		}
		err := dm.RemoveSkipRule(ctx, *space, *domain, *kind, strings.TrimSpace(fs.Arg(0)))
		return map[string]any{"ok": err == nil, "space": *space}, err
	default:
		return nil, fmt.Errorf("unknown doors skip subcommand %q (want list|add|remove)", sub)
	}
}

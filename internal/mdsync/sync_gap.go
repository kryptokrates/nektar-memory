package mdsync

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// SyncGapReport describes a non-destructive v3.4 Local-First cross-check between the local Git brain
// and a configured remote (`origin` or `nektar://`). It never runs `git pull`, `merge`, or `rebase`.
type SyncGapReport struct {
	Status         string `json:"status"` // in_sync | local_ahead | remote_ahead | diverged | filtered_remote | no_git | no_remote | offline
	Remote         string `json:"remote,omitempty"`
	RemoteURL      string `json:"remoteUrl,omitempty"`
	Branch         string `json:"branch,omitempty"`
	FilteredRemote bool   `json:"filteredRemote,omitempty"`
	Ahead          int    `json:"ahead,omitempty"`
	Behind         int    `json:"behind,omitempty"`
	Notice         string `json:"notice,omitempty"`
}

func runGitNoHooks(ctx context.Context, repoDir, emptyHooksDir string, args ...string) (string, error) {
	fullArgs := []string{"-c", "core.hooksPath=" + emptyHooksDir, "-C", repoDir}
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...) // #nosec G204 -- fixed git binary with hooks disabled
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// CheckGitSyncGap performs a non-destructive v3.4 Local-First cross-check against a Git remote.
// Local memory on disk is always kept authoritative; remote-only commits are surfaced as a sync-gap notice.
func CheckGitSyncGap(ctx context.Context, repoDir, preferredRemote string, fetchRemote bool) (*SyncGapReport, error) {
	absRoot, err := filepath.Abs(strings.TrimSpace(repoDir))
	if err != nil {
		return nil, err
	}
	if _, sErr := os.Stat(filepath.Join(absRoot, ".git")); sErr != nil {
		return &SyncGapReport{Status: "no_git"}, nil
	}
	if _, lErr := exec.LookPath("git"); lErr != nil {
		return &SyncGapReport{Status: "no_git"}, nil
	}
	emptyHooks, err := os.MkdirTemp("", "nektar-no-hooks-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(emptyHooks) }()

	gCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	remotesOut, err := runGitNoHooks(gCtx, absRoot, emptyHooks, "remote")
	if err != nil || remotesOut == "" {
		return &SyncGapReport{Status: "no_remote"}, nil
	}
	var names []string
	for _, r := range strings.Split(remotesOut, "\n") {
		if t := strings.TrimSpace(r); t != "" {
			names = append(names, t)
		}
	}
	if len(names) == 0 {
		return &SyncGapReport{Status: "no_remote"}, nil
	}
	chosen := strings.TrimSpace(preferredRemote)
	if chosen == "" {
		for _, n := range names {
			if n == "origin" {
				chosen = "origin"
				break
			}
		}
		if chosen == "" {
			chosen = names[0]
		}
	}

	remoteURL, _ := runGitNoHooks(gCtx, absRoot, emptyHooks, "remote", "get-url", chosen)
	rep := &SyncGapReport{
		Remote:         chosen,
		RemoteURL:      remoteURL,
		FilteredRemote: strings.HasPrefix(strings.ToLower(remoteURL), "nektar://") || strings.HasPrefix(strings.ToLower(remoteURL), "nektar+"),
	}
	if rep.FilteredRemote {
		rep.Status = "filtered_remote"
		rep.Notice = fmt.Sprintf("remote %q uses filtered nektar:// transport ([!LOCKED] stubs + L80 log redaction); divergent commit SHAs are expected by design", chosen)
		return rep, nil
	}

	branch, bErr := runGitNoHooks(gCtx, absRoot, emptyHooks, "rev-parse", "--abbrev-ref", "HEAD")
	if bErr != nil || branch == "" || branch == "HEAD" {
		branch = "main"
	}
	rep.Branch = branch

	if fetchRemote {
		if _, fErr := runGitNoHooks(gCtx, absRoot, emptyHooks, "fetch", "-q", chosen); fErr != nil {
			rep.Status = "offline"
			rep.Notice = fmt.Sprintf("remote %q unreachable during cross-check; continuing with authoritative local memory", chosen)
			return rep, nil
		}
	}

	ref := fmt.Sprintf("%s/%s", chosen, branch)
	countsOut, cErr := runGitNoHooks(gCtx, absRoot, emptyHooks, "rev-list", "--left-right", "--count", "HEAD..."+ref)
	if cErr != nil {
		rep.Status = "no_remote"
		return rep, nil
	}
	fields := strings.Fields(countsOut)
	if len(fields) == 2 {
		rep.Ahead, _ = strconv.Atoi(fields[0])
		rep.Behind, _ = strconv.Atoi(fields[1])
	}
	switch {
	case rep.Ahead == 0 && rep.Behind == 0:
		rep.Status = "in_sync"
	case rep.Ahead > 0 && rep.Behind == 0:
		rep.Status = "local_ahead"
		rep.Notice = fmt.Sprintf("local brain has %d unpushed commit(s) ahead of %s", rep.Ahead, ref)
	case rep.Ahead == 0 && rep.Behind > 0:
		rep.Status = "remote_ahead"
		rep.Notice = fmt.Sprintf("sync gap: remote %s has %d commit(s) not on this machine; local memory kept authoritative (v3.4 local-first)", ref, rep.Behind)
	default:
		rep.Status = "diverged"
		rep.Notice = fmt.Sprintf("sync gap: local brain (+%d) and remote %s (+%d) diverged; local memory kept authoritative (never overwrite blindly)", rep.Ahead, ref, rep.Behind)
	}
	return rep, nil
}

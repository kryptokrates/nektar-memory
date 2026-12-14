package gitremote

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/kryptokrates/nektar-memory/internal/doors"
)

var (
	// ErrPublicRemoteBlocked is returned fail-closed when a Git remote is confirmed PUBLIC on GitHub or Gitee.
	ErrPublicRemoteBlocked = errors.New("gitremote: push to PUBLIC repository is hard-blocked to protect private brain memory")
	// ErrUnknownRemoteVisibility is returned fail-closed when remote visibility cannot be verified and no explicit allowPush override is configured.
	ErrUnknownRemoteVisibility = errors.New("gitremote: remote visibility is unverified (fail-closed)")
)

// RemoteVisibility classifies a Git remote's privacy posture.
type RemoteVisibility string

const (
	VisibilityPrivate RemoteVisibility = "private"
	VisibilityPublic  RemoteVisibility = "public"
	VisibilityUnknown RemoteVisibility = "unknown"
)

// RemoteVisibilityReport details a remote visibility check.
type RemoteVisibilityReport struct {
	Remote        string           `json:"remote"`
	URL           string           `json:"url"`
	Provider      string           `json:"provider"`
	OwnerRepo     string           `json:"ownerRepo,omitempty"`
	Visibility    RemoteVisibility `json:"visibility"`
	Allowed       bool             `json:"allowed"`
	AllowOverride bool             `json:"allowOverride,omitempty"`
	Reason        string           `json:"reason"`
}

// PrePushReport details a full pre-push safety & visibility inspection.
type PrePushReport struct {
	OK            bool                    `json:"ok"`
	Remote        *RemoteVisibilityReport `json:"remote"`
	BrainDetected bool                    `json:"brainDetected"`
	BlobsScanned  int                     `json:"blobsScanned"`
	LogsScanned   int                     `json:"logsScanned"`
}

var (
	quarantineHooksOnce sync.Once
	quarantineHooksDir  string
)

func emptyHooksQuarantineDir() string {
	quarantineHooksOnce.Do(func() {
		dir := filepath.Join(os.TempDir(), "nektar-git-no-hooks")
		_ = os.MkdirAll(dir, 0o755)
		quarantineHooksDir = dir
	})
	return quarantineHooksDir
}

var strippedEnvPrefixes = []string{
	"ANTHROPIC_",
	"OPENAI_",
	"GEMINI_",
	"GOOGLE_API_KEY",
	"DEEPSEEK_",
	"OPENROUTER_",
	"CURSOR_",
	"XAI_",
	"MISTRAL_",
	"COHERE_",
	"LEDGER_VALUE",
	"NEKTAR_JUDGE_TOKEN",
	"NEKTAR_HTTP_TOKEN",
	"NEKTAR_OPERATOR_TOKEN",
}

// SafeGitCommand constructs a hook-quarantined `git` subprocess with all LLM/API secret env vars stripped
// and `core.hooksPath` pinned to an empty read-only directory via both CLI `-c` and `GIT_CONFIG_*` env vars.
func SafeGitCommand(ctx context.Context, repoDir string, args ...string) *exec.Cmd {
	noHooks := emptyHooksQuarantineDir()
	fullArgs := make([]string, 0, len(args)+2)
	fullArgs = append(fullArgs, "-c", "core.hooksPath="+noHooks)
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...) // #nosec G204 -- controlled git subprocess with quarantined hooks
	if strings.TrimSpace(repoDir) != "" {
		cmd.Dir = repoDir
	}
	cleanEnv := make([]string, 0, len(os.Environ())+4)
	for _, kv := range os.Environ() {
		upper := strings.ToUpper(kv)
		skip := false
		for _, pref := range strippedEnvPrefixes {
			if strings.HasPrefix(upper, pref) {
				skip = true
				break
			}
		}
		if strings.HasPrefix(upper, "GIT_CONFIG_") {
			skip = true
		}
		if !skip {
			cleanEnv = append(cleanEnv, kv)
		}
	}
	cleanEnv = append(cleanEnv,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=core.hooksPath",
		"GIT_CONFIG_VALUE_0="+noHooks,
	)
	cmd.Env = cleanEnv
	return cmd
}

func isNektarRemoteURL(rawURL string) bool {
	u := strings.ToLower(strings.TrimSpace(rawURL))
	return strings.HasPrefix(u, "nektar://") ||
		strings.HasPrefix(u, "nektar+http://") ||
		strings.HasPrefix(u, "nektar+https://")
}

func parseHostedGitRepo(rawURL string) (host, owner, repo string, ok bool) {
	u := strings.TrimSpace(rawURL)
	if u == "" || isNektarRemoteURL(u) {
		return "", "", "", false
	}
	// SCP-style `git@github.com:owner/repo.git`
	if strings.Contains(u, ":") && !strings.Contains(u, "://") {
		atIdx := strings.Index(u, "@")
		colonIdx := strings.Index(u, ":")
		if colonIdx > 0 && (atIdx < 0 || atIdx < colonIdx) {
			h := u[:colonIdx]
			if atIdx >= 0 {
				h = u[atIdx+1 : colonIdx]
			}
			pathPart := strings.Trim(strings.TrimSuffix(u[colonIdx+1:], ".git"), "/")
			segs := strings.Split(pathPart, "/")
			if len(segs) >= 2 {
				return strings.ToLower(h), segs[0], segs[1], true
			}
		}
	}
	parsed, err := url.Parse(u)
	if err != nil || parsed.Host == "" {
		return "", "", "", false
	}
	pathPart := strings.Trim(strings.TrimSuffix(parsed.Path, ".git"), "/")
	segs := strings.Split(pathPart, "/")
	if len(segs) < 2 {
		return strings.ToLower(parsed.Hostname()), "", "", false
	}
	return strings.ToLower(parsed.Hostname()), segs[0], segs[1], true
}

func isLocalFilesystemRemote(rawURL string) bool {
	u := strings.TrimSpace(rawURL)
	if strings.HasPrefix(u, "file://") || strings.HasPrefix(u, "/") || strings.HasPrefix(u, "./") || strings.HasPrefix(u, "../") {
		return true
	}
	if len(u) >= 3 && u[1] == ':' && (u[2] == '\\' || u[2] == '/') {
		return true
	}
	if !strings.Contains(u, "://") && !strings.Contains(u, ":") {
		if _, err := os.Stat(u); err == nil {
			return true
		}
	}
	return false
}

func gitAllowPushOverride(ctx context.Context, repoDir, remoteName string) bool {
	if strings.TrimSpace(repoDir) == "" || strings.TrimSpace(remoteName) == "" {
		return false
	}
	out, err := SafeGitCommand(ctx, repoDir, "config", "--bool", "nektar.allowPush."+remoteName).Output()
	if err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(string(out)), "true")
}

// CheckRemoteVisibility inspects `remoteURL` (resolving via `git remote get-url <remoteName>` when empty)
// and enforces fail-closed blocking against PUBLIC GitHub/Gitee repositories and unverified third-party remotes.
func CheckRemoteVisibility(
	ctx context.Context,
	httpClient *http.Client,
	repoDir, remoteName, remoteURL string,
) (*RemoteVisibilityReport, error) {
	rName := strings.TrimSpace(remoteName)
	if rName == "" {
		rName = "origin"
	}
	rURL := strings.TrimSpace(remoteURL)
	if rURL == "" && strings.TrimSpace(repoDir) != "" {
		out, err := SafeGitCommand(ctx, repoDir, "remote", "get-url", rName).Output()
		if err != nil {
			return nil, fmt.Errorf("gitremote: resolve remote %q url: %w", rName, err)
		}
		rURL = strings.TrimSpace(string(out))
	}
	if rURL == "" {
		return nil, errors.New("gitremote: remote URL is empty")
	}

	if isNektarRemoteURL(rURL) {
		return &RemoteVisibilityReport{
			Remote:     rName,
			URL:        rURL,
			Provider:   "nektar-glasswall",
			Visibility: VisibilityPrivate,
			Allowed:    true,
			Reason:     "Encrypted LightBSV Glass Wall remote (CLKA + blogs L80)",
		}, nil
	}
	if isLocalFilesystemRemote(rURL) {
		return &RemoteVisibilityReport{
			Remote:     rName,
			URL:        rURL,
			Provider:   "local-fs",
			Visibility: VisibilityPrivate,
			Allowed:    true,
			Reason:     "Local filesystem Git remote",
		}, nil
	}

	if httpClient == nil {
		httpClient = &http.Client{Timeout: 4 * time.Second}
	}
	allowOverride := gitAllowPushOverride(ctx, repoDir, rName)
	host, owner, repo, ok := parseHostedGitRepo(rURL)
	if ok && (host == "github.com" || strings.HasSuffix(host, ".github.com") || host == "gitee.com") {
		rep, err := probeGitHubOrGiteeVisibility(ctx, httpClient, rName, rURL, host, owner, repo, allowOverride)
		return rep, err
	}

	// Self-hosted / unknown Git provider: fail closed unless explicitly opted in via `git config --bool nektar.allowPush.<remote> true`.
	if allowOverride {
		return &RemoteVisibilityReport{
			Remote:        rName,
			URL:           rURL,
			Provider:      host,
			Visibility:    VisibilityUnknown,
			Allowed:       true,
			AllowOverride: true,
			Reason:        fmt.Sprintf("Allowed via explicit git config nektar.allowPush.%s=true", rName),
		}, nil
	}
	rep := &RemoteVisibilityReport{
		Remote:     rName,
		URL:        rURL,
		Provider:   host,
		Visibility: VisibilityUnknown,
		Allowed:    false,
		Reason:     fmt.Sprintf("Cannot verify whether remote %q (%s) is private. If this is your private server, authorize it with: git config --bool nektar.allowPush.%s true", rName, rURL, rName),
	}
	return rep, fmt.Errorf("%w: %s", ErrUnknownRemoteVisibility, rep.Reason)
}

func probeGitHubOrGiteeVisibility(
	ctx context.Context,
	httpClient *http.Client,
	remoteName, remoteURL, host, owner, repo string,
	allowOverride bool,
) (*RemoteVisibilityReport, error) {
	ownerRepo := owner + "/" + repo
	var apiURL string
	provider := "github"
	if host == "gitee.com" {
		provider = "gitee"
		apiURL = fmt.Sprintf("https://gitee.com/api/v5/repos/%s/%s", url.PathEscape(owner), url.PathEscape(repo))
	} else {
		apiBase := strings.TrimRight(strings.TrimSpace(os.Getenv("NEKTAR_GITHUB_API_BASE")), "/")
		if apiBase == "" {
			apiBase = "https://api.github.com"
		}
		apiURL = fmt.Sprintf("%s/repos/%s/%s", apiBase, url.PathEscape(owner), url.PathEscape(repo))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "nektar-memory-push-guard/0.3")
	if provider == "github" {
		tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
		if tok == "" {
			tok = strings.TrimSpace(os.Getenv("GH_TOKEN"))
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}

	resp, err := httpClient.Do(req)
	if err == nil && resp != nil {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			var meta struct {
				Private *bool `json:"private"`
				Public  *bool `json:"public"`
			}
			if json.Unmarshal(body, &meta) == nil {
				isPublic := (meta.Private != nil && !*meta.Private) || (meta.Public != nil && *meta.Public)
				if isPublic {
					// PUBLIC REPOS ARE NEVER ALLOWED FOR BRAIN PUSHES — even if allowPush override was set!
					rep := &RemoteVisibilityReport{
						Remote:     remoteName,
						URL:        remoteURL,
						Provider:   provider,
						OwnerRepo:  ownerRepo,
						Visibility: VisibilityPublic,
						Allowed:    false,
						Reason:     fmt.Sprintf("BLOCKED: %s/%s is a PUBLIC %s repository! Switch the repo to Private or push via `nektar://<space>`.", owner, repo, provider),
					}
					return rep, fmt.Errorf("%w: %s", ErrPublicRemoteBlocked, rep.Reason)
				}
				if meta.Private != nil && *meta.Private {
					return &RemoteVisibilityReport{
						Remote:     remoteName,
						URL:        remoteURL,
						Provider:   provider,
						OwnerRepo:  ownerRepo,
						Visibility: VisibilityPrivate,
						Allowed:    true,
						Reason:     fmt.Sprintf("Confirmed private %s repository (%s)", provider, ownerRepo),
					}, nil
				}
			}
		}
	}

	// Note on GitHub 404 without token: private GitHub repos return 404 to unauthenticated callers,
	// AND non-existent repos also return 404 before auto-create or push. Require explicit allowPush or GITHUB_TOKEN.
	if allowOverride {
		return &RemoteVisibilityReport{
			Remote:        remoteName,
			URL:           remoteURL,
			Provider:      provider,
			OwnerRepo:     ownerRepo,
			Visibility:    VisibilityUnknown,
			Allowed:       true,
			AllowOverride: true,
			Reason:        fmt.Sprintf("Visibility unverified via API (private 404 or offline), permitted by git config nektar.allowPush.%s=true", remoteName),
		}, nil
	}
	rep := &RemoteVisibilityReport{
		Remote:     remoteName,
		URL:        remoteURL,
		Provider:   provider,
		OwnerRepo:  ownerRepo,
		Visibility: VisibilityUnknown,
		Allowed:    false,
		Reason:     fmt.Sprintf("Could not confirm %s (%s) is private (set GITHUB_TOKEN or run `git config --bool nektar.allowPush.%s true` after confirming the repo is Private).", ownerRepo, provider, remoteName),
	}
	return rep, fmt.Errorf("%w: %s", ErrUnknownRemoteVisibility, rep.Reason)
}

func isBrainRepoPath(relSlash string) bool {
	low := strings.ToLower(strings.TrimPrefix(relSlash, "./"))
	return low == "brain.md" ||
		strings.HasPrefix(low, "soul/") ||
		strings.HasPrefix(low, "memory/") ||
		strings.HasPrefix(low, "handoff/") ||
		strings.HasPrefix(low, "log/") ||
		strings.HasPrefix(low, "vault/") ||
		strings.HasPrefix(low, "env/")
}

const zeroGitOID = "0000000000000000000000000000000000000000"

// PrePushCheckRepo implements the Git `pre-push` safety gate:
//  1. Detects whether any pushed tree carries brain paths (`BRAIN.md`, `soul/`, `memory/`, `handoff/`, `log/`, `vault/`, `env/`).
//  2. Blocks PUBLIC GitHub/Gitee remotes (and unverified unknown remotes without `nektar.allowPush.<remote>=true`).
//  3. On EVERY non-`nektar://` remote (Dual-Remote protection — Fix #3!), runs `doors.CheckPushSecretSafety` across
//     every pushed blob INCLUDING `log/**` so secrets pasted into user prompts cannot leak to GitHub/Gitee!
func PrePushCheckRepo(
	ctx context.Context,
	httpClient *http.Client,
	repoDir, remoteName, remoteURL string,
	stdin io.Reader,
) (*PrePushReport, error) {
	var localSHAs []string
	type pushRange struct {
		localSHA  string
		remoteSHA string
	}
	var ranges []pushRange
	if stdin != nil {
		sc := bufio.NewScanner(stdin)
		for sc.Scan() {
			fields := strings.Fields(strings.TrimSpace(sc.Text()))
			if len(fields) >= 4 {
				if fields[1] == zeroGitOID {
					continue // Branch deletion push
				}
				localSHAs = append(localSHAs, fields[1])
				ranges = append(ranges, pushRange{localSHA: fields[1], remoteSHA: fields[3]})
			}
		}
	}
	if len(localSHAs) == 0 {
		out, err := SafeGitCommand(ctx, repoDir, "rev-parse", "--verify", "HEAD").Output()
		if err == nil && strings.TrimSpace(string(out)) != "" {
			sha := strings.TrimSpace(string(out))
			localSHAs = append(localSHAs, sha)
			ranges = append(ranges, pushRange{localSHA: sha, remoteSHA: zeroGitOID})
		}
	}

	// Determine whether repo/push contains any brain files and collect blobs to scan.
	brainDetected := false
	type blobTarget struct {
		commit string
		path   string
	}
	seenTarget := make(map[string]bool)
	var toScan []blobTarget

	for _, rg := range ranges {
		// Check full tree of localSHA to see if this branch is a Brain repo.
		treeOut, err := SafeGitCommand(ctx, repoDir, "ls-tree", "-r", "--name-only", rg.localSHA).Output()
		if err != nil {
			continue
		}
		var treePaths []string
		for _, line := range strings.Split(strings.ReplaceAll(string(treeOut), "\r\n", "\n"), "\n") {
			p := strings.TrimSpace(line)
			if p == "" {
				continue
			}
			treePaths = append(treePaths, p)
			if isBrainRepoPath(p) {
				brainDetected = true
			}
		}

		// Collect changed files across pushed range (or entire tree when remoteSHA == 0000... or unreachable).
		var candidatePaths []string
		if rg.remoteSHA != "" && rg.remoteSHA != zeroGitOID {
			diffOut, dErr := SafeGitCommand(ctx, repoDir, "diff", "--name-only", "--diff-filter=ACMR", rg.remoteSHA+".."+rg.localSHA).Output()
			if dErr == nil {
				for _, line := range strings.Split(strings.ReplaceAll(string(diffOut), "\r\n", "\n"), "\n") {
					if p := strings.TrimSpace(line); p != "" {
						candidatePaths = append(candidatePaths, p)
					}
				}
			}
		}
		if len(candidatePaths) == 0 {
			candidatePaths = treePaths
		}
		for _, p := range candidatePaths {
			k := rg.localSHA + ":" + p
			if !seenTarget[k] {
				seenTarget[k] = true
				toScan = append(toScan, blobTarget{commit: rg.localSHA, path: p})
			}
		}
	}

	vis, visErr := CheckRemoteVisibility(ctx, httpClient, repoDir, remoteName, remoteURL)
	if brainDetected && visErr != nil {
		return &PrePushReport{
			OK:            false,
			Remote:        vis,
			BrainDetected: true,
		}, visErr
	}

	blobsScanned := 0
	logsScanned := 0
	if vis != nil && !isNektarRemoteURL(vis.URL) {
		for _, bt := range toScan {
			blobBytes, bErr := SafeGitCommand(ctx, repoDir, "show", bt.commit+":"+bt.path).Output()
			if bErr != nil {
				continue
			}
			blobsScanned++
			if strings.HasPrefix(strings.ToLower(bt.path), "log/") {
				logsScanned++
			}
			if sErr := doors.CheckPushSecretSafety(bt.path, blobBytes); sErr != nil {
				return &PrePushReport{
					OK:            false,
					Remote:        vis,
					BrainDetected: brainDetected,
					BlobsScanned:  blobsScanned,
					LogsScanned:   logsScanned,
				}, sErr
			}
		}
	}

	return &PrePushReport{
		OK:            true,
		Remote:        vis,
		BrainDetected: brainDetected,
		BlobsScanned:  blobsScanned,
		LogsScanned:   logsScanned,
	}, nil
}

// InstallPrePushGuardHook installs a POSIX `.git/hooks/pre-push` script running `nektar-memory brain pre-push-check`.
func InstallPrePushGuardHook(repoDir, binaryPath string) (string, error) {
	if strings.TrimSpace(repoDir) == "" {
		repoDir = "."
	}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return "", err
	}
	bin := strings.TrimSpace(binaryPath)
	if bin == "" {
		if exe, eErr := os.Executable(); eErr == nil && strings.TrimSpace(exe) != "" {
			bin = exe
		} else {
			bin = "nektar-memory"
		}
	}
	binSlash := filepath.ToSlash(bin)
	hooksDir := filepath.Join(absRepo, ".git", "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		return "", err
	}
	hookPath := filepath.Join(hooksDir, "pre-push")
	var buf bytes.Buffer
	buf.WriteString("#!/bin/sh\n")
	buf.WriteString("# Installed by nektar-memory: blocks PUBLIC repo pushes & scans pushed blobs (including log/**) for secrets.\n")
	buf.WriteString("set -eu\n")
	fmt.Fprintf(&buf, "%q brain pre-push-check -dir %q -remote \"${1:-origin}\" -url \"${2:-}\"\n", binSlash, filepath.ToSlash(absRepo))

	mode := os.FileMode(0o755)
	if runtime.GOOS == "windows" {
		mode = 0o700
	}
	if err := os.WriteFile(hookPath, buf.Bytes(), mode); err != nil {
		return "", err
	}
	return hookPath, nil
}

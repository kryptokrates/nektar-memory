package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-memory/internal/extract"
)

const (
	prMarkerStart = "<!-- nektar-verified-work:start -->"
	prMarkerEnd   = "<!-- nektar-verified-work:end -->"
)

var (
	reGHPRCreateCmd  = regexp.MustCompile(`(?i)\bgh\s+pr\s+create\b`)
	reGitHubPRURL    = regexp.MustCompile(`https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pull/([0-9]+)`)
	ghBinaryOverride string // used by unit tests to inject a deterministic fake `gh` binary
)

type prAutoAttachInput struct {
	ClientID   string
	SessionID  string
	Space      string
	CWD        string
	ToolInput  []byte
	ToolOutput []byte
}

type prProofProvider interface {
	FetchPRProofBlock(ctx context.Context, clientID, space, sessionID, cwd string) (markdownBlock string, secretsScrubbed int, err error)
}

func (b *InProcessBackend) FetchPRProofBlock(ctx context.Context, _, space, sessionID, cwd string) (string, int, error) {
	if b == nil || b.BuildPRProof == nil {
		return "", 0, nil
	}
	return b.BuildPRProof(ctx, space, sessionID, cwd)
}

func (d *DaemonHTTPBackend) FetchPRProofBlock(ctx context.Context, clientID, space, sessionID, cwd string) (string, int, error) {
	if d == nil || d.BaseURL == "" {
		return "", 0, nil
	}
	raw, code, err := d.doJSON(ctx, clientID, http.MethodPost, "/v1/pr/proof", true, map[string]any{
		"space":      space,
		"sessionId":  sessionID,
		"cwd":        cwd,
		"allowDraft": false,
	})
	if err != nil || code != http.StatusOK {
		return "", 0, err
	}
	var resp struct {
		OK              bool   `json:"ok"`
		MarkdownBlock   string `json:"markdownBlock"`
		SecretsScrubbed int    `json:"secretsScrubbed"`
	}
	if uErr := json.Unmarshal(raw, &resp); uErr != nil {
		return "", 0, uErr
	}
	if !resp.OK {
		return "", 0, nil
	}
	return resp.MarkdownBlock, resp.SecretsScrubbed, nil
}

func mergePRDescriptionWithBlock(existingBody, proofBlock string) string {
	block := strings.TrimSpace(proofBlock)
	if block == "" {
		return existingBody
	}
	norm := strings.ReplaceAll(existingBody, "\r\n", "\n")
	startIdx := strings.Index(norm, prMarkerStart)
	endIdx := strings.Index(norm, prMarkerEnd)
	if startIdx >= 0 && endIdx > startIdx {
		endAfter := endIdx + len(prMarkerEnd)
		prefix := strings.TrimRight(norm[:startIdx], " \t\n")
		suffix := strings.TrimLeft(norm[endAfter:], " \t\n")
		var parts []string
		if prefix != "" {
			parts = append(parts, prefix)
		}
		parts = append(parts, block)
		if suffix != "" {
			parts = append(parts, suffix)
		}
		return strings.Join(parts, "\n\n") + "\n"
	}
	trimmed := strings.TrimRight(norm, " \t\n")
	if trimmed == "" {
		return block + "\n"
	}
	return trimmed + "\n\n---\n\n" + block + "\n"
}

func extractShellCommandFromHookInput(raw []byte) string {
	var parsed struct {
		Command     extract.FlexShellCommand `json:"command"`
		Cmd         extract.FlexShellCommand `json:"cmd"`
		CommandLine extract.FlexShellCommand `json:"CommandLine"`
	}
	if json.Unmarshal(raw, &parsed) == nil {
		if s := firstNonEmptyStr(string(parsed.Command), string(parsed.Cmd), string(parsed.CommandLine)); s != "" {
			return s
		}
	}
	return string(raw)
}

func maybeAutoAttachGitHubPRProof(ctx context.Context, b Backend, in prAutoAttachInput) string {
	if strings.TrimSpace(os.Getenv("NEKTAR_NO_AUTO_PR_PROOF")) == "1" {
		return ""
	}
	prov, ok := b.(prProofProvider)
	if !ok {
		return ""
	}
	cmdStr := extractShellCommandFromHookInput(in.ToolInput)
	if !reGHPRCreateCmd.MatchString(cmdStr) {
		return ""
	}
	m := reGitHubPRURL.FindSubmatch(in.ToolOutput)
	if len(m) != 2 {
		return ""
	}
	prURL := string(m[0])
	prNum := string(m[1])

	ghCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	// Promote verified work if eligible right before minting the PR card so tests/edits in this session are sealed!
	_ = maybeAutoPromoteBackendSession(ghCtx, b, in.ClientID, in.SessionID)

	proofMD, _, err := prov.FetchPRProofBlock(ghCtx, in.ClientID, in.Space, in.SessionID, in.CWD)
	if err != nil || strings.TrimSpace(proofMD) == "" {
		return ""
	}

	ghBin := "gh"
	if ghBinaryOverride != "" {
		ghBin = ghBinaryOverride
	}

	viewCmd := exec.CommandContext(ghCtx, ghBin, "pr", "view", prURL, "--json", "body", "-q", ".body") //nolint:gosec // read-only gh pr view on verified GitHub PR URL
	if in.CWD != "" {
		viewCmd.Dir = in.CWD
	}
	existingBytes, vErr := viewCmd.Output()
	if vErr != nil {
		return ""
	}
	mergedBody := mergePRDescriptionWithBlock(string(existingBytes), proofMD)

	editCmd := exec.CommandContext(ghCtx, ghBin, "pr", "edit", prURL, "--body-file", "-") //nolint:gosec // updates created GitHub PR body via stdin
	if in.CWD != "" {
		editCmd.Dir = in.CWD
	}
	editCmd.Stdin = bytes.NewBufferString(mergedBody)
	if eErr := editCmd.Run(); eErr != nil {
		return ""
	}
	return fmt.Sprintf("✓ Nektar attached Verified Agent Work Proof to PR #%s (0 secrets exposed)", prNum)
}

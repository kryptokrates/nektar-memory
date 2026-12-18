package extract

import (
	"path/filepath"
	"strings"

	policy "github.com/kryptokrates/nektar-core/guard"
)

// SessionMessage represents one chronological transcript message inspected during passive session synthesis.
type SessionMessage struct {
	Role string
	Text string
}

// SessionToolActivity represents one observed tool invocation from a coding session.
type SessionToolActivity struct {
	ToolName string
	FilePath string
	Command  string
	Summary  string
}

// SessionTranscriptInput feeds deterministic zero-LLM session capsule synthesis.
type SessionTranscriptInput struct {
	SessionID string
	Client    string
	Space     string
	CWD       string
	Branch    string
	Messages  []SessionMessage
	Tools     []SessionToolActivity
}

// SessionCapsuleDraft holds the scrubbed, bounded summary fields ready for memindex.UpsertSessionCapsule.
type SessionCapsuleDraft struct {
	PromptGoal     string
	FilesTouched   []string
	CommandsRun    []string
	OutcomeSummary string
	ToolCount      int
}

func scrubSessionField(raw string, maxChars int) string {
	t := strings.TrimSpace(raw)
	if t == "" {
		return ""
	}
	sr := policy.Scrub(t)
	if sr.Verdict == policy.ScrubBlocked || len(sr.BlockedRules) > 0 {
		lines := strings.Split(t, "\n")
		for i, l := range lines {
			lsr := policy.Scrub(l)
			if lsr.Verdict == policy.ScrubBlocked || len(lsr.BlockedRules) > 0 {
				lines[i] = "[REDACTED-SECRET]"
			} else if lsr.SanitizedText != "" {
				lines[i] = lsr.SanitizedText
			}
		}
		t = strings.Join(lines, "\n")
	} else if sr.SanitizedText != "" && sr.Verdict == policy.ScrubRedacted {
		t = sr.SanitizedText
	}
	// Collapse excessive whitespace into compact readable lines.
	var compact []string
	for _, line := range StripNonDirectiveBlocks(t) {
		c := strings.Join(strings.Fields(line), " ")
		if c != "" {
			compact = append(compact, c)
		}
	}
	if len(compact) > 0 {
		t = strings.Join(compact, " ")
	} else {
		t = strings.Join(strings.Fields(t), " ")
	}
	if maxChars > 0 && len(t) > maxChars {
		t = strings.TrimSpace(t[:maxChars-3]) + "..."
	}
	return t
}

func normalizeWorkspaceRelPath(cwd, rawPath string) string {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return ""
	}
	if cwd != "" && filepath.IsAbs(p) {
		if absCWD, err := filepath.Abs(cwd); err == nil {
			if rel, rErr := filepath.Rel(absCWD, p); rErr == nil && !strings.HasPrefix(rel, "..") && rel != "." {
				return filepath.ToSlash(rel)
			}
		}
	}
	clean := filepath.ToSlash(filepath.Clean(p))
	clean = strings.TrimPrefix(clean, "./")
	if clean == "." || strings.HasPrefix(clean, "../") {
		return ""
	}
	return clean
}

// SynthesizeSessionCapsule deterministically extracts a coding session's human goal, touched files,
// executed commands, and final outcome with zero LLM calls and automatic secret scrubbing.
func SynthesizeSessionCapsule(in SessionTranscriptInput) SessionCapsuleDraft {
	var firstUser, latestUser, latestAssistant string
	for _, m := range in.Messages {
		role := strings.ToLower(strings.TrimSpace(m.Role))
		txt := strings.TrimSpace(m.Text)
		if txt == "" {
			continue
		}
		switch role {
		case "user", "human":
			if firstUser == "" {
				firstUser = txt
			}
			latestUser = txt
		case "assistant", "agent", "model":
			latestAssistant = txt
		}
	}

	goal := scrubSessionField(firstUser, 280)
	if latestUser != "" && latestUser != firstUser {
		follow := scrubSessionField(latestUser, 160)
		if follow != "" && !strings.EqualFold(follow, goal) {
			goal = strings.TrimSpace(goal + " -> " + follow)
			if len(goal) > 360 {
				goal = goal[:357] + "..."
			}
		}
	}

	fileSeen := make(map[string]bool)
	var files []string
	cmdSeen := make(map[string]bool)
	var cmds []string

	for _, t := range in.Tools {
		if rel := normalizeWorkspaceRelPath(in.CWD, t.FilePath); rel != "" && !fileSeen[rel] && len(files) < 40 {
			fileSeen[rel] = true
			files = append(files, rel)
		}
		if cmd := scrubSessionField(t.Command, 110); cmd != "" && !cmdSeen[cmd] && len(cmds) < 20 {
			cmdSeen[cmd] = true
			cmds = append(cmds, cmd)
		}
	}

	outcome := scrubSessionField(latestAssistant, 380)
	if outcome == "" && len(in.Tools) > 0 {
		lastSum := scrubSessionField(in.Tools[len(in.Tools)-1].Summary, 240)
		if lastSum != "" {
			outcome = lastSum
		}
	}

	return SessionCapsuleDraft{
		PromptGoal:     goal,
		FilesTouched:   files,
		CommandsRun:    cmds,
		OutcomeSummary: outcome,
		ToolCount:      len(in.Tools),
	}
}

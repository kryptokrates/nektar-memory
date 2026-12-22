package memindex

import (
	"strings"

	"github.com/kryptokrates/nektar-core/guard"
)

func sanitizeSessionText(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return raw
	}
	// Strip [!LOCK] / [!ONLY-ME] / <!-- nektar:lock --> / [LOCK]...[/LOCK] spans before indexing.
	safe := strings.Join(stripFencesAndLockedCallouts(strings.ReplaceAll(raw, "\r\n", "\n")), "\n")
	res := guard.Scrub(safe)
	if res.Verdict == guard.ScrubBlocked || len(res.BlockedRules) > 0 {
		return "[redacted: secret content withheld from session index]"
	}
	if res.Verdict == guard.ScrubRedacted && res.SanitizedText != "" {
		return res.SanitizedText
	}
	return strings.TrimSpace(safe)
}

func sanitizeSessionCapsule(cap *SessionCapsule) {
	if cap == nil {
		return
	}
	cap.PromptGoal = sanitizeSessionText(cap.PromptGoal)
	cap.OutcomeSummary = sanitizeSessionText(cap.OutcomeSummary)
	for i := range cap.CommandsRun {
		cap.CommandsRun[i] = sanitizeSessionText(cap.CommandsRun[i])
	}
	for i := range cap.DiscardedAttempts {
		cap.DiscardedAttempts[i] = sanitizeSessionText(cap.DiscardedAttempts[i])
	}
}

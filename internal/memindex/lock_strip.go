package memindex

import "strings"

type lockStripState struct {
	inFence       bool
	fenceChar     byte
	inLock        bool
	inCommentLock bool
	inBracketLock bool
	bracketClose  string
}

func (st *lockStripState) toggleFence(trimmed string) bool {
	if st.inCommentLock || st.inBracketLock || (!strings.HasPrefix(trimmed, "```") && !strings.HasPrefix(trimmed, "~~~")) {
		return false
	}
	ch := trimmed[0]
	if !st.inFence {
		st.inFence, st.fenceChar = true, ch
	} else if ch == st.fenceChar {
		st.inFence, st.fenceChar = false, 0
	}
	return true
}

func (st *lockStripState) consumeOpenClose(trimmed, lower string) bool {
	if st.inCommentLock {
		if hasCommentLockClose(lower) {
			st.inCommentLock = false
		}
		return true
	}
	if st.inBracketLock {
		if strings.Contains(lower, st.bracketClose) {
			st.inBracketLock, st.bracketClose = false, ""
		}
		return true
	}
	if hasCommentLockOpen(lower) {
		if !hasCommentLockClose(lower) {
			st.inCommentLock = true
		}
		return true
	}
	if after, ok := strings.CutPrefix(trimmed, ">"); ok {
		if isLockCalloutHeader(strings.ToUpper(strings.TrimSpace(after))) {
			st.inLock = true
			return true
		}
		return st.inLock
	}
	st.inLock = false
	if closeTag := matchBracketLockOpen(lower); closeTag != "" {
		if !strings.Contains(lower, closeTag) {
			st.inBracketLock, st.bracketClose = true, closeTag
		}
		return true
	}
	return false
}

// StripInlineLockedCallouts strips `> [!LOCK]`, `> [!LOCKED]`, `> [!ONLY-ME]`, `> [!ONLY_ME]`,
// `<!-- nektar:lock -->...<!-- /nektar:lock -->`, `<!-- nektar:only-me -->`, `[LOCK]...[/LOCK]`,
// `[!LOCK]...[/!LOCK]`, and `[ONLY-ME]...[/ONLY-ME]` while preserving fenced code blocks so unlocked
// code symbols remain searchable and locked secrets never enter indexes.
func StripInlineLockedCallouts(body string) string {
	norm := strings.ReplaceAll(body, "\r\n", "\n")
	lowAll := strings.ToLower(norm)
	if !strings.Contains(lowAll, "[!") && !strings.Contains(lowAll, "[lock]") &&
		!strings.Contains(lowAll, "[only-me]") && !strings.Contains(lowAll, "[only_me]") &&
		!strings.Contains(lowAll, "nektar:lock") && !strings.Contains(lowAll, "nektar:only-me") &&
		!strings.Contains(lowAll, "nektar:only_me") {
		return norm
	}
	lines := strings.Split(norm, "\n")
	out := make([]string, 0, len(lines))
	var st lockStripState
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if st.inLock && !strings.HasPrefix(trimmed, ">") {
			st.inLock = false
		}
		if st.toggleFence(trimmed) || st.inFence {
			out = append(out, line)
			continue
		}
		if st.consumeOpenClose(trimmed, strings.ToLower(trimmed)) {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func hasCommentLockOpen(lower string) bool {
	return strings.Contains(lower, "<!-- nektar:lock -->") || strings.Contains(lower, "<!-- nektar:only-me -->") || strings.Contains(lower, "<!-- nektar:only_me -->")
}

func hasCommentLockClose(lower string) bool {
	return strings.Contains(lower, "<!-- /nektar:lock -->") || strings.Contains(lower, "<!-- /nektar:only-me -->") || strings.Contains(lower, "<!-- /nektar:only_me -->")
}

func isLockCalloutHeader(innerUpper string) bool {
	for _, pfx := range []string{"[!LOCK]", "[!LOCK ", "[!LOCKED]", "[!LOCKED ", "[!ONLY-ME]", "[!ONLY-ME ", "[!ONLY_ME]", "[!ONLY_ME "} {
		if strings.HasPrefix(innerUpper, pfx) {
			return true
		}
	}
	return false
}

func matchBracketLockOpen(lower string) string {
	for _, pair := range [][2]string{
		{"[!lock]", "[/!lock]"},
		{"[lock]", "[/lock]"},
		{"[only-me]", "[/only-me]"},
		{"[only_me]", "[/only_me]"},
	} {
		if strings.Contains(lower, pair[0]) {
			return pair[1]
		}
	}
	return ""
}

func stripInlineLockedCallouts(body string) string {
	return StripInlineLockedCallouts(body)
}

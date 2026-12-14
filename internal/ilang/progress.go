package ilang

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ProgressEntry represents a canonical ::PROGRESS{date|done|next|unverified} handoff line.
type ProgressEntry struct {
	Date       string `json:"date"`
	Done       string `json:"done"`
	Next       string `json:"next"`
	Unverified string `json:"unverified"`
	Raw        string `json:"raw,omitempty"`
}

var reProgressBlock = regexp.MustCompile(`::PROGRESS\{([^}\r\n]+)\}`)

// ParseProgressBlocks extracts all ::PROGRESS{...} entries from text (e.g. handoff/CURRENT.md).
// Supports both positional (`date|done|next|unverified`) and keyed (`date:...|done:...|next:...|unverified:...`) forms.
func ParseProgressBlocks(text string) []ProgressEntry {
	matches := reProgressBlock.FindAllStringSubmatch(text, -1)
	if len(matches) == 0 {
		return nil
	}
	out := make([]ProgressEntry, 0, len(matches))
	for _, m := range matches {
		body := strings.TrimSpace(m[1])
		parts := strings.Split(body, "|")
		var pe ProgressEntry
		pe.Raw = m[0]
		keyed := false
		for _, p := range parts {
			k, v, ok := strings.Cut(strings.TrimSpace(p), ":")
			if ok {
				switch strings.ToLower(strings.TrimSpace(k)) {
				case "date":
					pe.Date = strings.TrimSpace(v)
					keyed = true
				case "done":
					pe.Done = strings.TrimSpace(v)
					keyed = true
				case "next":
					pe.Next = strings.TrimSpace(v)
					keyed = true
				case "unverified":
					pe.Unverified = strings.TrimSpace(v)
					keyed = true
				}
			}
		}
		if !keyed {
			if len(parts) > 0 {
				pe.Date = strings.TrimSpace(parts[0])
			}
			if len(parts) > 1 {
				pe.Done = strings.TrimSpace(parts[1])
			}
			if len(parts) > 2 {
				pe.Next = strings.TrimSpace(parts[2])
			}
			if len(parts) > 3 {
				pe.Unverified = strings.TrimSpace(parts[3])
			}
		}
		out = append(out, pe)
	}
	return out
}

// LatestProgress returns the last ::PROGRESS entry in text, or nil if none exists.
func LatestProgress(text string) *ProgressEntry {
	entries := ParseProgressBlocks(text)
	if len(entries) == 0 {
		return nil
	}
	last := entries[len(entries)-1]
	return &last
}

// ValidateProgress verifies required fields on a ::PROGRESS handoff entry.
func ValidateProgress(p ProgressEntry) error {
	if strings.TrimSpace(p.Date) == "" {
		return errors.New("ilang: ::PROGRESS missing date")
	}
	if strings.TrimSpace(p.Done) == "" && strings.TrimSpace(p.Next) == "" {
		return errors.New("ilang: ::PROGRESS must state at least done or next")
	}
	return nil
}

// FormatProgressBlock formats a canonical keyed ::PROGRESS line safe for Markdown and handoff/CURRENT.md.
func FormatProgressBlock(p ProgressEntry) string {
	clean := func(s string) string {
		s = strings.ReplaceAll(strings.TrimSpace(s), "|", "/")
		s = strings.ReplaceAll(s, "{", "(")
		s = strings.ReplaceAll(s, "}", ")")
		s = strings.ReplaceAll(s, "\r", " ")
		s = strings.ReplaceAll(s, "\n", " ")
		return s
	}
	unv := clean(p.Unverified)
	if unv == "" {
		unv = "none"
	}
	return fmt.Sprintf("::PROGRESS{date:%s|done:%s|next:%s|unverified:%s}",
		clean(p.Date), clean(p.Done), clean(p.Next), unv)
}

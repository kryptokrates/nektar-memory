package fragstore

import (
	"context"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/sergi/go-diff/diffmatchpatch"
)

// ResolveFragmentAuthor determines the originating writer label for a stored fragment,
// preferring cryptographic Provenance.Source when specific and falling back to local write logs.
func ResolveFragmentAuthor(r store.FragmentRecord, writers map[int64]string) string {
	var provSrc string
	if len(r.Provenance) > 0 {
		if prov, err := core.ParseProvenance(r.Provenance); err == nil {
			provSrc = strings.TrimSpace(prov.Source)
		}
	}
	writerSrc := ""
	if writers != nil {
		writerSrc = strings.TrimSpace(writers[r.Seq])
	}
	if provSrc != "" && !strings.EqualFold(provSrc, "agent") {
		return provSrc
	}
	if writerSrc != "" {
		return writerSrc
	}
	if provSrc != "" {
		return provSrc
	}
	return "local"
}

// IsHumanAuthor reports whether author identifies a local human owner surface rather than an AI agent.
func IsHumanAuthor(author string) bool {
	a := strings.ToLower(strings.TrimSpace(author))
	return a == "owner" ||
		strings.HasPrefix(a, "owner:") ||
		a == "human" ||
		strings.HasPrefix(a, "human:") ||
		a == "cli" ||
		a == "obsidian" ||
		a == "desktop"
}

// FormatAuthorLabel renders a compact, human-readable "Who said it" label from a stored author ID.
func FormatAuthorLabel(author string) string {
	raw := strings.TrimSpace(author)
	low := strings.ToLower(raw)
	switch low {
	case "", "agent":
		return "AI Agent"
	case "owner", "human":
		return "You"
	case "owner:obsidian", "human:obsidian", "obsidian":
		return "You (Obsidian)"
	case "owner:desktop", "human:desktop", "desktop":
		return "You (Desktop)"
	case "owner:cli", "human:cli", "cli":
		return "You (CLI)"
	case "hermes", "mcp:hermes", "agent:hermes", "hermes-agent":
		return "Hermes"
	case "claude", "claude-code", "mcp:claude", "mcp:claude-code":
		return "Claude Code"
	case "cursor", "mcp:cursor":
		return "Cursor"
	case "antigravity", "mcp:antigravity":
		return "Antigravity"
	case "codex", "mcp:codex":
		return "Codex"
	case "gemini", "mcp:gemini":
		return "Gemini"
	case "mcp":
		return "MCP Client"
	case "http":
		return "Local HTTP"
	case "share":
		return "Shared Packet"
	}
	if strings.HasPrefix(low, "owner:") {
		suffix := strings.TrimSpace(raw[len("owner:"):])
		if suffix == "" {
			return "You"
		}
		return "You (" + suffix + ")"
	}
	if strings.HasPrefix(low, "human:") {
		suffix := strings.TrimSpace(raw[len("human:"):])
		if suffix == "" {
			return "You"
		}
		return "You (" + suffix + ")"
	}
	if strings.HasPrefix(low, "mcp:") {
		if trimmed := strings.TrimSpace(raw[len("mcp:"):]); trimmed != "" {
			return trimmed
		}
	}
	return raw
}

// DirectSupersedesTarget extracts the immediate parent fragment sequence superseded by r in space.
func DirectSupersedesTarget(r store.FragmentRecord, space string) int64 {
	if r.Supersedes > 0 {
		return r.Supersedes
	}
	if len(r.Provenance) == 0 {
		return 0
	}
	prov, err := core.ParseProvenance(r.Provenance)
	if err != nil {
		return 0
	}
	for _, e := range prov.Refines {
		if e.Kind == core.RefinementSupersedes && e.TargetSeq > 0 && (e.TargetShard == "" || e.TargetShard == space) {
			return e.TargetSeq
		}
	}
	return 0
}

// ResolveSpaceVersionDepths computes the 1-based revision number along each fragment's supersedes chain.
func ResolveSpaceVersionDepths(recs []store.FragmentRecord, space string) map[int64]int {
	bySeq := make(map[int64]store.FragmentRecord, len(recs))
	for _, r := range recs {
		if r.Seq > 0 {
			bySeq[r.Seq] = r
		}
	}
	depths := make(map[int64]int, len(bySeq))
	var resolve func(seq int64, visiting map[int64]bool) int
	resolve = func(seq int64, visiting map[int64]bool) int {
		if d, ok := depths[seq]; ok {
			return d
		}
		rec, exists := bySeq[seq]
		if !exists || visiting[seq] {
			return 1
		}
		parent := DirectSupersedesTarget(rec, space)
		if parent <= 0 || parent == seq {
			depths[seq] = 1
			return 1
		}
		if _, pExists := bySeq[parent]; !pExists {
			depths[seq] = 1
			return 1
		}
		visiting[seq] = true
		d := resolve(parent, visiting) + 1
		delete(visiting, seq)
		depths[seq] = d
		return d
	}
	for seq := range bySeq {
		resolve(seq, make(map[int64]bool, 8))
	}
	return depths
}

// ResolveFragmentAuthorMap builds a seq -> author map for all fragments in recs using NoteWriters fallback.
func ResolveFragmentAuthorMap(ctx context.Context, recs []store.FragmentRecord, loadWriters func() map[int64]string) map[int64]string {
	var writers map[int64]string
	if loadWriters != nil {
		writers = loadWriters()
	}
	out := make(map[int64]string, len(recs))
	for _, r := range recs {
		if r.Seq > 0 {
			out[r.Seq] = ResolveFragmentAuthor(r, writers)
		}
	}
	_ = ctx
	return out
}

// ComputeLineDiff produces compact Myers line diff entries ("- ...", "+ ...") and a short summary.
func ComputeLineDiff(oldText, newText string) ([]string, string) {
	if oldText == newText {
		return nil, "No text change (zone/metadata update)"
	}
	dmp := diffmatchpatch.New()
	a, b, lineArr := dmp.DiffLinesToChars(oldText, newText)
	diffs := dmp.DiffMain(a, b, false)
	diffs = dmp.DiffCharsToLines(diffs, lineArr)

	var (
		lines   []string
		added   int
		removed int
	)
	const maxDiffLines = 24
	for _, d := range diffs {
		if d.Type == diffmatchpatch.DiffEqual {
			continue
		}
		prefix := "+ "
		if d.Type == diffmatchpatch.DiffDelete {
			prefix = "- "
		}
		rawLines := strings.Split(strings.TrimSuffix(d.Text, "\n"), "\n")
		for _, ln := range rawLines {
			if d.Type == diffmatchpatch.DiffInsert {
				added++
			} else {
				removed++
			}
			if len(lines) < maxDiffLines {
				lines = append(lines, prefix+ln)
			}
		}
	}
	if added+removed > len(lines) {
		lines = append(lines, fmt.Sprintf("... (+%d more changed line(s))", added+removed-len(lines)))
	}
	return lines, fmt.Sprintf("+%d / -%d lines", added, removed)
}

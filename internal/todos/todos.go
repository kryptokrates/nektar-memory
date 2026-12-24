// Package todos keeps a shared, Memory-native todo list: your own checkbox lines in each Space's
// todos.md plus the `next:` items agents write in signed ::PROGRESS handoffs (never edited in place).
package todos

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/kryptokrates/nektar-memory/internal/ilang"
)

const (
	// File is the per-Space checkbox list owned by the user.
	File = "todos.md"
	// HandoffFile holds the agents' ::PROGRESS handoff lines.
	HandoffFile = "handoff/CURRENT.md"

	doneNextSuffix = " (done · was next)"
	fileHeader     = "# Todos\n\n"
)

// Store is the minimal Memory file access the todo list needs.
type Store interface {
	Spaces(ctx context.Context) ([]string, error)
	ReadFile(ctx context.Context, space, path string) (string, bool)
	WriteFile(ctx context.Context, space, path, text string) error
}

// Item is one open (or done) todo.
type Item struct {
	ID     string `json:"id"`
	Space  string `json:"space"`
	Text   string `json:"text"`
	Source string `json:"source"` // you | agent
	Origin string `json:"origin"` // todos | handoff
	Done   bool   `json:"done"`
}

type line struct {
	text string
	done bool
	next bool // a "done" line that hides an agent `next:` item
	idx  int
}

func normalize(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

func itemID(space, origin, text string) string {
	sum := sha256.Sum256([]byte(space + "\x00" + origin + "\x00" + normalize(text)))
	return hex.EncodeToString(sum[:6])
}

func parseTodoLines(md string) []line {
	var out []line
	for i, raw := range strings.Split(md, "\n") {
		t := strings.TrimSpace(raw)
		var done bool
		switch {
		case strings.HasPrefix(t, "- [ ] "), strings.HasPrefix(t, "* [ ] "):
		case strings.HasPrefix(strings.ToLower(t), "- [x] "), strings.HasPrefix(strings.ToLower(t), "* [x] "):
			done = true
		default:
			continue
		}
		body := strings.TrimSpace(t[6:])
		l := line{text: body, done: done, idx: i}
		if done && strings.HasSuffix(body, doneNextSuffix) {
			l.text = strings.TrimSuffix(body, doneNextSuffix)
			l.next = true
		}
		if l.text != "" {
			out = append(out, l)
		}
	}
	return out
}

func nextItems(handoff string) []string {
	p := ilang.LatestProgress(handoff)
	if p == nil {
		return nil
	}
	var out []string
	for _, part := range strings.Split(p.Next, ";") {
		t := strings.TrimSpace(part)
		switch strings.ToLower(t) {
		case "", "-", "none", "n/a":
			continue
		}
		out = append(out, t)
	}
	return out
}

// SpaceItems returns the todos of one Space: agent `next:` items first (hidden once ticked), then yours, newest first.
func SpaceItems(ctx context.Context, st Store, space string, includeDone bool) []Item {
	md, _ := st.ReadFile(ctx, space, File)
	lines := parseTodoLines(md)
	hidden := make(map[string]bool)
	for _, l := range lines {
		if l.next {
			hidden[normalize(l.text)] = true
		}
	}
	var out []Item
	if handoff, ok := st.ReadFile(ctx, space, HandoffFile); ok {
		for _, t := range nextItems(handoff) {
			done := hidden[normalize(t)]
			if done && !includeDone {
				continue
			}
			out = append(out, Item{ID: itemID(space, "handoff", t), Space: space, Text: t, Source: "agent", Origin: "handoff", Done: done})
		}
	}
	for i := len(lines) - 1; i >= 0; i-- {
		l := lines[i]
		if l.next || (l.done && !includeDone) {
			continue
		}
		out = append(out, Item{ID: itemID(space, "todos", l.text), Space: space, Text: l.text, Source: "you", Origin: "todos", Done: l.done})
	}
	return out
}

// List returns open todos across all Spaces.
func List(ctx context.Context, st Store, includeDone bool) ([]Item, error) {
	spaces, err := st.Spaces(ctx)
	if err != nil {
		return nil, err
	}
	out := []Item{}
	for _, sp := range spaces {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		out = append(out, SpaceItems(ctx, st, sp, includeDone)...)
	}
	return out, nil
}

func cleanText(s string) string {
	return strings.TrimSpace(strings.Join(strings.Fields(strings.ReplaceAll(s, "\n", " ")), " "))
}

// Add appends `- [ ] text` to the Space's todos.md (creating it when missing).
func Add(ctx context.Context, st Store, space, text string) (Item, error) {
	t := cleanText(text)
	if strings.TrimSpace(space) == "" || t == "" {
		return Item{}, errors.New("todos: space and text are required")
	}
	md, ok := st.ReadFile(ctx, space, File)
	if !ok || strings.TrimSpace(md) == "" {
		md = fileHeader
	}
	md = strings.TrimRight(md, "\n") + "\n- [ ] " + t + "\n"
	if err := st.WriteFile(ctx, space, File, md); err != nil {
		return Item{}, err
	}
	return Item{ID: itemID(space, "todos", t), Space: space, Text: t, Source: "you", Origin: "todos"}, nil
}

// Complete ticks a todo. Your own items flip `- [ ]` to `- [x]`; agent `next:` items are never edited
// inside the signed handoff — a `- [x] <item> (done · was next)` line is appended to todos.md instead.
func Complete(ctx context.Context, st Store, space, id string) (Item, error) {
	for _, it := range SpaceItems(ctx, st, space, false) {
		if it.ID != id {
			continue
		}
		md, ok := st.ReadFile(ctx, space, File)
		if !ok || strings.TrimSpace(md) == "" {
			md = fileHeader
		}
		if it.Origin == "handoff" {
			md = strings.TrimRight(md, "\n") + "\n- [x] " + it.Text + doneNextSuffix + "\n"
		} else {
			rows := strings.Split(md, "\n")
			for _, l := range parseTodoLines(md) {
				if !l.done && normalize(l.text) == normalize(it.Text) {
					rows[l.idx] = strings.Replace(rows[l.idx], "[ ]", "[x]", 1)
					break
				}
			}
			md = strings.Join(rows, "\n")
		}
		if err := st.WriteFile(ctx, space, File, md); err != nil {
			return Item{}, err
		}
		it.Done = true
		return it, nil
	}
	return Item{}, errors.New("todos: item not found (it may already be done)")
}

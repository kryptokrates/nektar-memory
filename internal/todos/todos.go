// Package todos stores shared, immutable fragment-native todos (Class: "todo").
// Each todo is its own hash-addressed fragment; completing one appends a new
// Supersedes fragment (done: true) instead of rewriting a mutable todos.md file.
// Agent `next:` items from signed ::PROGRESS handoffs are surfaced alongside
// user todos and closed by appending a todo-done fragment referencing the handoff item.
package todos

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-memory/internal/ilang"
)

// FragmentClass is the immutable Memory Fragment class for todo items.
const FragmentClass = "todo"

// FragmentRecord is the minimal fragment projection needed by package todos.
type FragmentRecord struct {
	Space      string
	Seq        int64
	Class      string
	Text       string
	Supersedes int64
}

// Store is the fragment-native persistence interface for todos.
type Store interface {
	Spaces(ctx context.Context) ([]string, error)
	ListFragments(ctx context.Context, space string) ([]FragmentRecord, error)
	CommitTodo(ctx context.Context, space, text string, supersedes int64) (int64, error)
}

// Item is one open (or done) fragment-backed todo.
type Item struct {
	ID     string `json:"id"`
	Space  string `json:"space"`
	Seq    int64  `json:"seq,omitempty"`
	Text   string `json:"text"`
	Source string `json:"source"` // you | agent
	Origin string `json:"origin"` // todo | handoff
	Done   bool   `json:"done"`
}

type todoPayload struct {
	Kind      string `json:"kind"` // "todo"
	Text      string `json:"text"`
	Done      bool   `json:"done"`
	Origin    string `json:"origin"` // "todo" | "handoff"
	RefItemID string `json:"refItemId,omitempty"`
}

func normalize(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

func itemID(space, origin, text string) string {
	sum := sha256.Sum256([]byte(space + "\x00" + origin + "\x00" + normalize(text)))
	return hex.EncodeToString(sum[:6])
}

func cleanText(s string) string {
	return strings.TrimSpace(strings.Join(strings.Fields(strings.ReplaceAll(s, "\n", " ")), " "))
}

func encodeTodo(p todoPayload) string {
	p.Kind = FragmentClass
	b, _ := json.Marshal(p)
	return string(b)
}

func decodeTodo(raw string) (todoPayload, bool) {
	var p todoPayload
	if json.Unmarshal([]byte(strings.TrimSpace(raw)), &p) != nil || p.Kind != FragmentClass || cleanText(p.Text) == "" {
		return todoPayload{}, false
	}
	return p, true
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

// SpaceItems replays immutable todo fragments and the latest ::PROGRESS handoff fragment in space.
func SpaceItems(ctx context.Context, st Store, space string, includeDone bool) []Item {
	frags, err := st.ListFragments(ctx, space)
	if err != nil {
		return nil
	}
	superseded := make(map[int64]bool)
	for _, f := range frags {
		if f.Supersedes > 0 {
			superseded[f.Supersedes] = true
		}
	}
	closedHandoff := make(map[string]bool)
	var own []Item
	var latestHandoff string
	for _, f := range frags {
		if strings.EqualFold(f.Class, "handoff") || strings.Contains(f.Text, "::PROGRESS{") {
			latestHandoff = f.Text
		}
		if !strings.EqualFold(f.Class, FragmentClass) {
			continue
		}
		p, ok := decodeTodo(f.Text)
		if !ok {
			continue
		}
		if p.Origin == "handoff" && p.Done {
			closedHandoff[normalize(p.Text)] = true
			continue
		}
		if superseded[f.Seq] {
			continue
		}
		if p.Done && !includeDone {
			continue
		}
		own = append(own, Item{
			ID:     itemID(space, "todo", p.Text),
			Space:  space,
			Seq:    f.Seq,
			Text:   p.Text,
			Source: "you",
			Origin: "todo",
			Done:   p.Done,
		})
	}
	var out []Item
	if latestHandoff != "" {
		for _, t := range nextItems(latestHandoff) {
			done := closedHandoff[normalize(t)]
			if done && !includeDone {
				continue
			}
			out = append(out, Item{
				ID: itemID(space, "handoff", t), Space: space, Text: t,
				Source: "agent", Origin: "handoff", Done: done,
			})
		}
	}
	for i := len(own) - 1; i >= 0; i-- {
		out = append(out, own[i])
	}
	return out
}

// List returns todos across all Spaces.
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

// Add commits one new immutable todo fragment (Class: "todo").
func Add(ctx context.Context, st Store, space, text string) (Item, error) {
	t := cleanText(text)
	if strings.TrimSpace(space) == "" || t == "" {
		return Item{}, errors.New("todos: space and text are required")
	}
	payload := encodeTodo(todoPayload{Text: t, Done: false, Origin: "todo"})
	seq, err := st.CommitTodo(ctx, space, payload, 0)
	if err != nil {
		return Item{}, err
	}
	return Item{ID: itemID(space, "todo", t), Space: space, Seq: seq, Text: t, Source: "you", Origin: "todo"}, nil
}

// Complete closes a todo by appending a new done fragment (Supersedes seq for own todos;
// refItemId tombstone fragment for agent ::PROGRESS items so signed handoffs are never mutated).
func Complete(ctx context.Context, st Store, space, id string) (Item, error) {
	for _, it := range SpaceItems(ctx, st, space, false) {
		if it.ID != id {
			continue
		}
		payload := encodeTodo(todoPayload{
			Text: it.Text, Done: true, Origin: it.Origin, RefItemID: it.ID,
		})
		seq, err := st.CommitTodo(ctx, space, payload, it.Seq)
		if err != nil {
			return Item{}, fmt.Errorf("todos: commit completion fragment: %w", err)
		}
		it.Seq = seq
		it.Done = true
		return it, nil
	}
	return Item{}, errors.New("todos: item not found (it may already be done)")
}

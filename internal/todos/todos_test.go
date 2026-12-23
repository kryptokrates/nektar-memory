package todos

import (
	"context"
	"strings"
	"testing"
)

type memStore struct{ files map[string]string }

func (m *memStore) Spaces(context.Context) ([]string, error) { return []string{"dev"}, nil }
func (m *memStore) ReadFile(_ context.Context, space, path string) (string, bool) {
	v, ok := m.files[space+"/"+path]
	return v, ok
}
func (m *memStore) WriteFile(_ context.Context, space, path, text string) error {
	m.files[space+"/"+path] = text
	return nil
}

func TestTodosMergeAgentNextAndNeverEditSignedHandoff(t *testing.T) {
	ctx := context.Background()
	handoff := "# Handoff\n::PROGRESS{date:2026-12-23|done:step1|next:migrate @PROD_DB; write docs|unverified:none}\n"
	st := &memStore{files: map[string]string{"dev/" + HandoffFile: handoff}}

	if _, err := Add(ctx, st, "dev", "renew domain"); err != nil {
		t.Fatalf("Add: %v", err)
	}
	items, err := List(ctx, st, false)
	if err != nil || len(items) != 3 {
		t.Fatalf("expected 2 agent + 1 own todo, got %+v err=%v", items, err)
	}
	if items[0].Source != "agent" || items[0].Text != "migrate @PROD_DB" || items[2].Source != "you" {
		t.Fatalf("unexpected order/sources: %+v", items)
	}

	if _, err := Complete(ctx, st, "dev", items[0].ID); err != nil {
		t.Fatalf("Complete agent item: %v", err)
	}
	if st.files["dev/"+HandoffFile] != handoff {
		t.Fatal("signed ::PROGRESS handoff must never be edited in place")
	}
	if _, err := Complete(ctx, st, "dev", items[2].ID); err != nil {
		t.Fatalf("Complete own item: %v", err)
	}
	md := st.files["dev/"+File]
	if !strings.Contains(md, "- [x] renew domain") || !strings.Contains(md, "- [x] migrate @PROD_DB (done · was next)") {
		t.Fatalf("unexpected todos.md:\n%s", md)
	}
	left, _ := List(ctx, st, false)
	if len(left) != 1 || left[0].Text != "write docs" {
		t.Fatalf("expected only 'write docs' open, got %+v", left)
	}
}

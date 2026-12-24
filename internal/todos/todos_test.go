package todos

import (
	"context"
	"testing"
)

type memStore struct {
	frags []FragmentRecord
	next  int64
}

func (m *memStore) Spaces(context.Context) ([]string, error) { return []string{"dev"}, nil }
func (m *memStore) ListFragments(context.Context, string) ([]FragmentRecord, error) {
	return append([]FragmentRecord(nil), m.frags...), nil
}
func (m *memStore) CommitTodo(_ context.Context, space, text string, supersedes int64) (int64, error) {
	m.next++
	m.frags = append(m.frags, FragmentRecord{
		Space: space, Seq: m.next, Class: FragmentClass, Text: text, Supersedes: supersedes,
	})
	return m.next, nil
}

func TestTodosFragmentNativeAndNeverEditSignedHandoff(t *testing.T) {
	ctx := context.Background()
	handoff := "# Handoff\n::PROGRESS{date:2026-12-23|done:step1|next:migrate @PROD_DB; write docs|unverified:none}\n"
	st := &memStore{
		next:  1,
		frags: []FragmentRecord{{Space: "dev", Seq: 1, Class: "handoff", Text: handoff}},
	}

	added, err := Add(ctx, st, "dev", "renew domain")
	if err != nil || added.Seq != 2 {
		t.Fatalf("Add: item=%+v err=%v", added, err)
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
	if st.frags[0].Text != handoff {
		t.Fatal("signed ::PROGRESS handoff fragment must never be edited in place")
	}
	doneOwn, err := Complete(ctx, st, "dev", items[2].ID)
	if err != nil || !doneOwn.Done || st.frags[len(st.frags)-1].Supersedes != added.Seq {
		t.Fatalf("expected Supersedes=%d completion fragment, got %+v last=%+v err=%v", added.Seq, doneOwn, st.frags[len(st.frags)-1], err)
	}
	left, _ := List(ctx, st, false)
	if len(left) != 1 || left[0].Text != "write docs" {
		t.Fatalf("expected only 'write docs' open, got %+v", left)
	}
}

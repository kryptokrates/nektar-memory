package hooks

import (
	"testing"

	"github.com/speakeasy-api/agenthooks"
)

func TestExtractLatestProgressLineAndSubagentFence(t *testing.T) {
	notes := []PrefetchNote{
		{Space: "brain", Seq: 1, Text: "```md\n::PROGRESS{fake:inside_fence}\n```\nSome prose."},
		{Space: "brain", Seq: 2, Text: "# Handoff\n::PROGRESS{date:2026-12-14|done:step1|next:migrate @PROD_DB|handoff_seq:2|by:owner_confirmed}\n"},
	}
	got := extractLatestProgressLineFromNotes(notes)
	want := "::PROGRESS{date:2026-12-14|done:step1|next:migrate @PROD_DB|handoff_seq:2|by:owner_confirmed}"
	if got != want {
		t.Fatalf("extractLatestProgressLineFromNotes = %q, want %q", got, want)
	}

	evPrimary := &agenthooks.Event{}
	evPrimary.Session.ID = "sess-123"
	if isSubagentHookEvent(evPrimary) {
		t.Fatal("expected sess-123 to be primary, got subagent=true")
	}
	evSub := &agenthooks.Event{}
	evSub.Session.ID = "subagent-worker-9"
	if !isSubagentHookEvent(evSub) {
		t.Fatal("expected subagent-worker-9 to trigger read-only fence")
	}
	t.Setenv("NEKTAR_SUBAGENT", "1")
	if !isSubagentHookEvent(evPrimary) {
		t.Fatal("expected NEKTAR_SUBAGENT=1 to trigger read-only fence")
	}
}

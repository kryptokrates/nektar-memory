package memindex

import (
	"context"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/store"
)

// TestSessionCapsuleAndGraphStripAllLockSyntaxAndSecrets covers H-09:
// [!LOCK], [!ONLY-ME], <!-- nektar:lock -->, [LOCK]...[/LOCK], and raw secrets
// MUST never leak into session_capsules FTS5 or Markdown link graphs.
func TestSessionCapsuleAndGraphStripAllLockSyntaxAndSecrets(t *testing.T) {
	db, err := store.OpenWithMigrations(":memory:", Migration)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	idx, err := New(db)
	if err != nil {
		t.Fatal(err)
	}

	rawMD := "Public link [[KeepMe]]\n" +
		"> [!ONLY-ME]\n> [[HiddenOnlyMe]] #secretOnlyMe\n\n" +
		"<!-- nektar:lock -->[[HiddenHTML]] #secretHtml<!-- /nektar:lock -->\n" +
		"[LOCK][[HiddenTag]] #secretTag[/LOCK]\n"
	g := ExtractMarkdownGraph("notes/sample.md", rawMD)
	for _, e := range g.Edges {
		if strings.Contains(strings.ToLower(e.DstTarget), "hidden") {
			t.Fatalf("H-09 REGRESSION: locked link leaked into graph edges: %+v", e)
		}
	}
	for _, tag := range g.Tags {
		if strings.Contains(strings.ToLower(tag), "secret") {
			t.Fatalf("H-09 REGRESSION: locked tag leaked into graph tags: %q", tag)
		}
	}

	fakeSecret := "sk-" + "proj-supersecretkey1234567890abcdef"
	if err := idx.UpsertSessionCapsule(context.Background(), SessionCapsule{
		SessionID:      "sess-h09",
		Client:         "claude",
		Space:          "personal",
		PromptGoal:     "Goal\n<!-- nektar:lock -->TopSecretLockToken<!-- /nektar:lock -->\nClean summary",
		OutcomeSummary: "Rotated " + fakeSecret + " safely",
	}); err != nil {
		t.Fatalf("UpsertSessionCapsule: %v", err)
	}
	got, err := idx.GetSessionCapsule(context.Background(), "sess-h09")
	if err != nil {
		t.Fatalf("GetSessionCapsule: %v", err)
	}
	if strings.Contains(got.PromptGoal, "TopSecretLockToken") {
		t.Fatalf("H-09 REGRESSION: locked span leaked into session PromptGoal: %q", got.PromptGoal)
	}
	if strings.Contains(got.OutcomeSummary, fakeSecret) {
		t.Fatalf("H-09 REGRESSION: raw API key leaked into session OutcomeSummary: %q", got.OutcomeSummary)
	}
}

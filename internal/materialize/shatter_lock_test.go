package materialize

import (
	"strings"
	"testing"
)

func TestShatterDocumentSiphonsCalloutAndBracketLocks(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{
			name: "obsidian_callout",
			src:  "# Note\n\nPublic line.\n\n> [!LOCK]\n> SECRET_ALPHA_991\n",
		},
		{
			name: "bracket_bang_lock",
			src:  "# Note\n\nPublic line.\n\n[!LOCK]\nSECRET_ALPHA_991\n[/!LOCK]\n",
		},
		{
			name: "bracket_plain_lock",
			src:  "# Note\n\nPublic line.\n\n[LOCK]\nSECRET_ALPHA_991\n[/LOCK]\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sh := ShatterDocument("note.md", "text/markdown", tc.src)
			if len(sh.Locks) != 1 {
				t.Fatalf("want 1 lock block, got %d", len(sh.Locks))
			}
			if !strings.Contains(sh.Locks[0].SecretText, "SECRET_ALPHA_991") {
				t.Fatalf("expected secret in LockBlock, got %q", sh.Locks[0].SecretText)
			}
			for _, sl := range sh.Slots {
				if strings.Contains(sl.BodyTemplate, "SECRET_ALPHA_991") {
					t.Fatalf("secret leaked into public slot template %q: %q", sl.Key, sl.BodyTemplate)
				}
			}
		})
	}

	// Code spans and fenced code blocks must NEVER be mis-siphoned as locks.
	codeDoc := "# Docs\n\nUse `[!LOCK]example[/!LOCK]` in prose.\n\n```md\n[!LOCK]\nDOC_EXAMPLE_ONLY\n[/!LOCK]\n```\n"
	shCode := ShatterDocument("docs.md", "text/markdown", codeDoc)
	if len(shCode.Locks) != 0 {
		t.Fatalf("expected 0 locks inside code blocks/spans, got %d: %+v", len(shCode.Locks), shCode.Locks)
	}

	// Combining > [!LOCK] callout with downstream [LOCK]...[/LOCK] and [!LOCK]...[/!LOCK] must siphon ALL three without swallowing prose!
	mixedDoc := "# Mixed\n\nPublic intro.\n\n> [!LOCK]\n> CALLOUT_SECRET_1\n\nPublic middle.\n\n[LOCK]BRACKET_SECRET_2[/LOCK]\n\n[!LOCK]\nBANG_BRACKET_SECRET_3\n[/!LOCK]\n"
	shMix := ShatterDocument("mixed.md", "text/markdown", mixedDoc)
	if len(shMix.Locks) != 3 {
		t.Fatalf("want 3 distinct locks in mixed doc, got %d: %+v", len(shMix.Locks), shMix.Locks)
	}
	joinedSlots := ""
	for _, sl := range shMix.Slots {
		joinedSlots += sl.BodyTemplate + sl.SeparatorAfter
	}
	if !strings.Contains(joinedSlots, "Public middle.") {
		t.Fatalf("public middle prose was swallowed: %q", joinedSlots)
	}
	for _, sec := range []string{"CALLOUT_SECRET_1", "BRACKET_SECRET_2", "BANG_BRACKET_SECRET_3"} {
		if strings.Contains(joinedSlots, sec) {
			t.Fatalf("secret %q leaked into public slots: %q", sec, joinedSlots)
		}
	}
}

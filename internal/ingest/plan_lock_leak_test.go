package ingest

import (
	"bytes"
	"testing"
)

func TestPlanExtractedDocWithLocksNeverLeaksRawTreeBytes(t *testing.T) {
	cases := []struct {
		name   string
		md     string
		secret string
	}{
		{
			name:   "md-callout",
			md:     "# Runbook\n\nPublic intro.\n\n> [!LOCK]\n> PROD_TOKEN=super-secret-callout-9911\n",
			secret: "super-secret-callout-9911",
		},
		{
			name:   "html-comment-lock",
			md:     "# Runbook\n\nPublic intro.\n\n<!-- nektar:lock -->\nDB_PASS=super-secret-html-8822\n<!-- /nektar:lock -->\n",
			secret: "super-secret-html-8822",
		},
		{
			name:   "bracket-lock",
			md:     "# Runbook\n\nPublic intro.\n\n[LOCK]super-secret-bracket-7733[/LOCK]\n",
			secret: "super-secret-bracket-7733",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			op, blk, skip := planExtractedDoc(Request{Level: 25}, ExtractedDoc{
				Path:     "docs/runbook.md",
				Title:    "Runbook",
				Markdown: tc.md,
			}, map[string]ingestedFileState{}, false)
			if blk != nil || skip || op.shattered == nil {
				t.Fatalf("unexpected plan result: blk=%+v skip=%v op=%+v", blk, skip, op)
			}
			if len(op.shattered.Locks) == 0 {
				t.Fatalf("expected detected lock span for %s", tc.name)
			}
			if len(op.rawTreeBytes) != 0 && bytes.Contains(op.rawTreeBytes, []byte(tc.secret)) {
				t.Fatalf("SECRET LEAK: planExtractedDoc kept raw secret in rawTreeBytes: %q", string(op.rawTreeBytes))
			}
		})
	}
}

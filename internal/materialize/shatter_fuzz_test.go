package materialize

import (
	"testing"
)

func FuzzShatterDocument(f *testing.F) {
	f.Add("notes/spec.md", "text/markdown", "---\ntags: [a]\n---\n\n# Title\n\nBody.\n\n> [!LOCK]\n> secret\n")
	f.Add("ops/runbook.txt", "text/plain", "Header\n\nLine 1 [LOCK]tok[/LOCK] end.\n\nLine 2\n")
	f.Add("code/app.go", "text/plain", "package main\nfunc main() {}\n")
	f.Add("empty.md", "text/markdown", "")
	f.Fuzz(func(t *testing.T, relPath, mediaType, raw string) {
		doc := ShatterDocument(relPath, mediaType, raw)
		for _, sl := range doc.Slots {
			if sl.Key == "" || sl.Path == "" {
				t.Fatalf("empty slot key/path for %q: %+v", relPath, sl)
			}
		}
	})
}

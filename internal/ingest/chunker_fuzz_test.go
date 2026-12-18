package ingest

import (
	"testing"
)

func FuzzChunkDocument(f *testing.F) {
	f.Add("notes/alpen.md", "text/markdown", "---\ntags: [work, ch]\n---\n# AlpenCloud\nLinked to [[Client_Helvetia]].\n")
	f.Add("data/table.csv", "text/csv", "vendor,cap\nswisscom,50000\nshadycorp,0\n")
	f.Add("src/main.go", "text/plain", "package main\nfunc main() {}\n")
	f.Add("empty.md", "text/markdown", "")

	f.Fuzz(func(t *testing.T, relPath, mediaType, text string) {
		chunks := ChunkDocument(relPath, mediaType, text, 120)
		for i, ch := range chunks {
			if len(ch.Text) == 0 && len(text) > 0 {
				t.Fatalf("chunk %d unexpectedly empty for non-empty input", i)
			}
		}
	})
}

package nektarmemory_test

import (
	"go/ast"
	"strconv"
	"strings"
	"testing"
)

var bannedSection2ImportSubstrings = []string{
	"openai",
	"anthropic",
	"generative-ai",
	"genai",
	"ollama",
	"cohere",
	"hugot",
	"chromem",
	"qdrant",
	"weaviate",
	"milvus",
	"pinecone",
	"pgvector",
	"faiss",
	"hnsw",
	"langchain",
	"llamaindex",
	"transformers",
	"onnxruntime",
	"jdkato/prose",
	"gonum.org/v1/gonum/mat",
	"archive/zip",
}

// TestArchSection2NoStochasticEmbeddingOrLLMImports mechanically enforces arXiv:2506.13246v1 §2:
// zero LLM SDKs, zero neural embedding runtimes, and zero external vector databases inside nektar-memory.
func TestArchSection2NoStochasticEmbeddingOrLLMImports(t *testing.T) {
	walkProdGoFiles(t, []string{"internal", "cmd"}, func(relPath string, f *ast.File) {
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			low := strings.ToLower(p)
			for _, bad := range bannedSection2ImportSubstrings {
				if strings.Contains(low, bad) {
					t.Errorf("%s: forbidden stochastic/LLM/vector-DB import %q (matched %q; violates arXiv:2506.13246v1 §2)", relPath, p, bad)
				}
			}
		}
		if strings.HasPrefix(relPath, "internal/shingle/") {
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "time" && sel.Sel.Name == "Now" {
					t.Errorf("%s: forbidden wall-clock time.Now() in pure deterministic package shingle (violates arXiv:2506.13246v1 §2)", relPath)
				}
				return true
			})
		}
	})
}

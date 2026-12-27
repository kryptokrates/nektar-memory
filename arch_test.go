package nektarmemory_test

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const moduleInternalPrefix = "github.com/kryptokrates/nektar-memory/internal/"

var packageLayer = map[string]int{
	// Layer 0: leaf helpers, offline MIT iLang canon/validator, search index, extraction, importers, judge HTTP bridge.
	"fragstore":   0,
	"ilang":       0,
	"shingle":     0,
	"memindex":    0,
	"extract":     0,
	"importer":    0,
	"judgebridge": 0,

	// Layer 1: Markdown AST sync, universal slot shatter/materialize compiler, folder ingest, multi-client dock, hooks, cryptographic doors, fragment governance.
	"dock":        1,
	"doors":       1,
	"fraglaw":     1,
	"mdsync":      1,
	"materialize": 1,
	"ingest":      1,
	"hooks":       1,
	"spacesync":   1,
	"sweeps":      1,
	"todos":       1,

	// Layer 2: composed MemoryApp service and universal UI surface (RPC + A2UI v1.0 + MCP Apps).
	"service":   2,
	"uisurface": 2,

	// Layer 3: HTTP / MCP / embedded dashboard server and Git remote-helper transport.
	"server":    3,
	"gitremote": 3,

	// Layer 4: end-to-end tests.
	"e2e": 4,
}

// TestArchNoSyntheticMDPaths forbids fake filename synthesis in production fragment write paths.
func TestArchNoSyntheticMDPaths(t *testing.T) {
	forbidden := []string{"facts/%04d.md", "note-%d.md", "memory/notes/inline-", "rules/ilang_", "vault/secret-"}
	walkProdGoFiles(t, []string{"internal", "cmd"}, func(relPath string, f *ast.File) {
		ast.Inspect(f, func(n ast.Node) bool {
			bl, ok := n.(*ast.BasicLit)
			if !ok || bl.Kind != token.STRING {
				return true
			}
			for _, bad := range forbidden {
				if strings.Contains(bl.Value, bad) {
					t.Errorf("%s: forbidden synthetic .md path literal %q — address Memory Fragments by (space, seq, hdp)", relPath, bad)
				}
			}
			return true
		})
	})
}

func walkProdGoFiles(t *testing.T, roots []string, fn func(relPath string, f *ast.File)) {
	t.Helper()
	fset := token.NewFileSet()
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if d.Name() == "ui_dist" || d.Name() == "testdata" || d.Name() == "node_modules" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			f, pErr := parser.ParseFile(fset, path, nil, 0)
			if pErr != nil {
				t.Errorf("parse %s: %v", path, pErr)
				return nil
			}
			fn(filepath.ToSlash(path), f)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
}

func internalPkgName(relPath string) string {
	rest, ok := strings.CutPrefix(relPath, "internal/")
	if !ok {
		return ""
	}
	pkg, _, _ := strings.Cut(rest, "/")
	return pkg
}

func TestArchLayerBoundaries(t *testing.T) {
	walkProdGoFiles(t, []string{"internal"}, func(relPath string, f *ast.File) {
		srcPkg := internalPkgName(relPath)
		srcLayer, ok := packageLayer[srcPkg]
		if !ok {
			t.Errorf("%s: internal/%s is not registered in packageLayer (arch_test.go)", relPath, srcPkg)
			return
		}
		for _, imp := range f.Imports {
			target := strings.Trim(imp.Path.Value, `"`)
			dstPkg, isInternal := strings.CutPrefix(target, moduleInternalPrefix)
			if !isInternal {
				continue
			}
			dstPkg, _, _ = strings.Cut(dstPkg, "/")
			if dstPkg == srcPkg {
				continue
			}
			dstLayer, known := packageLayer[dstPkg]
			if !known {
				t.Errorf("%s: imports unregistered internal/%s", relPath, dstPkg)
				continue
			}
			if dstLayer > srcLayer {
				t.Errorf("%s: layer violation — internal/%s (L%d) must not import internal/%s (L%d)",
					relPath, srcPkg, srcLayer, dstPkg, dstLayer)
			}
		}
	})
}

func TestArchDRYAndPurityBoundaries(t *testing.T) {
	// nektar-memory must never pull in mangle-go or import the nektar Rules Go module directly,
	// nor duplicate nektar-core's private-key custody boundary.
	forbiddenImports := []string{
		"codeberg.org/TauCeti/mangle-go",
		"github.com/consensys/gnark",
		"github.com/kryptokrates/nektar",
	}
	forbiddenKeySel := map[string]bool{
		"PrivateKey":          true,
		"PrivateKeyFromBytes": true,
		"NewPrivateKey":       true,
		"PrivKeyFromBytes":    true,
		"GeneratePrivateKey":  true,
	}
	walkProdGoFiles(t, []string{"internal", "cmd"}, func(relPath string, f *ast.File) {
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if internalPkgName(relPath) == "ilang" && (p == "net/http" || strings.HasPrefix(p, "net/http/")) {
				t.Errorf("%s: internal/ilang must stay 100%% offline (forbidden import %q)", relPath, p)
			}
			for _, bad := range forbiddenImports {
				if p == bad || strings.HasPrefix(p, bad+"/") {
					t.Errorf("%s: forbidden import %q (violates 3-repo DRY separation)", relPath, p)
				}
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if ok && (id.Name == "ec" || id.Name == "dsecp") && forbiddenKeySel[sel.Sel.Name] {
				t.Errorf("%s: raw %s.%s reference outside nektar-core key-custody packages", relPath, id.Name, sel.Sel.Name)
			}
			if ok && id.Name == "http" && sel.Sel.Name == "DefaultClient" && strings.HasPrefix(relPath, "internal/") {
				t.Errorf("%s: forbidden http.DefaultClient in production package (use explicit timeout/SSRF-safe client)", relPath)
			}
			return true
		})
	})
}

// TestArchFileSizeRatchet prevents production Go files from regrowing into unmaintainable mega-files.
// Hard ceiling: zero production .go files >= 1200 LOC.
// New-file ceiling: <= 800 LOC unless pinned in legacyFileLineCeilings.
func TestArchFileSizeRatchet(t *testing.T) {
	const (
		hardMaxProdLines    = 1200
		defaultMaxProdLines = 750
	)
	legacyFileLineCeilings := map[string]int{
		"cmd/nektar-memory/main.go":            881,
		"internal/gitremote/hub_sync.go":       841,
		"internal/hooks/runner.go":             936,
		"internal/ilang/provenance.go":         842,
		"internal/judgebridge/client.go":       765,
		"internal/memindex/graph.go":           795,
		"internal/memindex/sessions.go":        760,
		"internal/service/app.go":              973,
		"internal/service/brain_provenance.go": 916,
	}

	seen := make(map[string]bool, len(legacyFileLineCeilings))
	walkProdGoFiles(t, []string{"internal", "cmd"}, func(relPath string, _ *ast.File) {
		raw, err := os.ReadFile(relPath)
		if err != nil {
			t.Errorf("read %s: %v", relPath, err)
			return
		}
		lines := bytes.Count(raw, []byte("\n"))
		if len(raw) > 0 && raw[len(raw)-1] != '\n' {
			lines++
		}
		if lines >= hardMaxProdLines {
			t.Errorf("%s: %d lines hits hard mega-file ceiling (>= %d LOC); split by domain responsibility", relPath, lines, hardMaxProdLines)
			return
		}
		if ceiling, pinned := legacyFileLineCeilings[relPath]; pinned {
			seen[relPath] = true
			if lines > ceiling {
				t.Errorf("%s: %d lines exceeds ratcheted ceiling %d LOC; extract cohesive helper file instead of growing legacy file", relPath, lines, ceiling)
			}
			return
		}
		if lines > defaultMaxProdLines {
			t.Errorf("%s: %d lines exceeds default new-file cap (%d LOC); split into focused files", relPath, lines, defaultMaxProdLines)
		}
	})
	for relPath := range legacyFileLineCeilings {
		if !seen[relPath] {
			t.Errorf("%s: stale entry in legacyFileLineCeilings (file removed/renamed); delete it to tighten ratchet", relPath)
		}
	}
}

// TestArchPackageSizeRatchet prevents lateral God-package sprawl across nektar-memory.
func TestArchPackageSizeRatchet(t *testing.T) {
	const defaultMaxPkgProdLines = 5000
	legacyPkgCeilings := map[string]int{
		"internal/service": 8600, // +keyless_broker.go remote SealFragment/HMAC/Manifest client (§7 split-custody)
	}

	got := make(map[string]int)
	walkProdGoFiles(t, []string{"internal", "cmd"}, func(relPath string, _ *ast.File) {
		pkgDir := filepath.ToSlash(filepath.Dir(relPath))
		raw, err := os.ReadFile(relPath)
		if err != nil {
			t.Errorf("read %s: %v", relPath, err)
			return
		}
		lines := bytes.Count(raw, []byte("\n"))
		if len(raw) > 0 && raw[len(raw)-1] != '\n' {
			lines++
		}
		got[pkgDir] += lines
	})

	for pkgDir, lines := range got {
		if ceiling, pinned := legacyPkgCeilings[pkgDir]; pinned {
			if lines > ceiling {
				t.Errorf("%s: package grew to %d prod LOC (exceeds anti-calcification ceiling %d LOC) — extract focused subpackage or prune dead code", pkgDir, lines, ceiling)
			}
			if lines <= defaultMaxPkgProdLines {
				t.Errorf("%s: shrunk to %d prod LOC (<= %d); remove from legacyPkgCeilings to tighten ratchet", pkgDir, lines, defaultMaxPkgProdLines)
			}
			continue
		}
		if lines > defaultMaxPkgProdLines {
			t.Errorf("%s: package grew to %d prod LOC (exceeds default package cap %d LOC); carve clean subpackage boundary", pkgDir, lines, defaultMaxPkgProdLines)
		}
	}
	for pkgDir := range legacyPkgCeilings {
		if _, ok := got[pkgDir]; !ok {
			t.Errorf("%s: stale entry in legacyPkgCeilings; delete it", pkgDir)
		}
	}
}

// TestArchAllowedDependencies enforces a strict dependency-cruiser-style package import allowlist
// across internal/* packages so horizontal same-layer tangles cannot silently form.
func TestArchAllowedDependencies(t *testing.T) {
	allowed := map[string]map[string]bool{
		"fragstore":   {},
		"ilang":       {},
		"shingle":     {},
		"memindex":    {"fragstore": true, "shingle": true},
		"extract":     {},
		"importer":    {"extract": true},
		"judgebridge": {"ilang": true},
		"dock":        {},
		"materialize": {},
		"doors":       {"memindex": true},
		"fraglaw":     {"doors": true, "fragstore": true, "ilang": true, "judgebridge": true, "materialize": true, "memindex": true},
		"mdsync":      {"ilang": true, "materialize": true},
		"ingest":      {"materialize": true},
		"hooks":       {"dock": true, "extract": true, "fragstore": true, "memindex": true},
		"spacesync":   {"fragstore": true, "materialize": true, "memindex": true},
		"sweeps":      {"memindex": true},
		"todos":       {"ilang": true},
		"service":     {"doors": true, "extract": true, "fraglaw": true, "fragstore": true, "ilang": true, "importer": true, "ingest": true, "judgebridge": true, "materialize": true, "mdsync": true, "memindex": true, "spacesync": true, "sweeps": true, "todos": true},
		"uisurface":   {"doors": true, "fraglaw": true, "fragstore": true, "memindex": true, "service": true},
		"gitremote":   {"doors": true, "judgebridge": true, "materialize": true, "mdsync": true, "service": true},
		"server":      {"dock": true, "doors": true, "extract": true, "fraglaw": true, "fragstore": true, "hooks": true, "ilang": true, "ingest": true, "judgebridge": true, "memindex": true, "service": true, "uisurface": true},
		"e2e":         {"dock": true, "doors": true, "extract": true, "fraglaw": true, "fragstore": true, "gitremote": true, "hooks": true, "ilang": true, "importer": true, "ingest": true, "judgebridge": true, "materialize": true, "mdsync": true, "memindex": true, "server": true, "service": true, "spacesync": true, "uisurface": true},
	}

	walkProdGoFiles(t, []string{"internal"}, func(relPath string, f *ast.File) {
		src := internalPkgName(relPath)
		allowSet, ok := allowed[src]
		if !ok {
			t.Errorf("%s: internal/%s missing from TestArchAllowedDependencies allowlist", relPath, src)
			return
		}
		for _, imp := range f.Imports {
			dst, isInternal := strings.CutPrefix(strings.Trim(imp.Path.Value, `"`), moduleInternalPrefix)
			if !isInternal {
				continue
			}
			dst, _, _ = strings.Cut(dst, "/")
			if dst == src {
				continue
			}
			if !allowSet[dst] {
				t.Errorf("%s: forbidden horizontal/spaghetti import internal/%s -> internal/%s (not in TestArchAllowedDependencies allowlist)", relPath, src, dst)
			}
		}
	})
}

// TestArchFileFanOutAndNoInitSpaghetti prevents high-fan-out glue files and new hidden func init() side effects.
func TestArchFileFanOutAndNoInitSpaghetti(t *testing.T) {
	const maxInternalImportsPerFile = 6
	allowedLegacyInits := map[string]bool{
		"internal/memindex/concept.go":          true,
		"internal/memindex/concept_everyday.go": true,
	}
	walkProdGoFiles(t, []string{"internal", "cmd"}, func(relPath string, f *ast.File) {
		seen := make(map[string]bool)
		for _, imp := range f.Imports {
			dst, ok := strings.CutPrefix(strings.Trim(imp.Path.Value, `"`), moduleInternalPrefix)
			if !ok {
				continue
			}
			dst, _, _ = strings.Cut(dst, "/")
			seen[dst] = true
		}
		if len(seen) > maxInternalImportsPerFile {
			t.Errorf("%s: imports %d internal packages (max %d) — split orchestration to avoid spaghetti coupling", relPath, len(seen), maxInternalImportsPerFile)
		}
		for _, decl := range f.Decls {
			if fd, ok := decl.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Name.Name == "init" && !allowedLegacyInits[relPath] {
				t.Errorf("%s: forbidden hidden func init() side effect — use explicit initialization instead", relPath)
			}
		}
	})
}

// TestArchNoPathBasedSecurityBypass forbids path-prefix exemptions from creeping back into
// governance, untrusted-channel shields, Secret Door harvesting, or epistemic classification.
func TestArchNoPathBasedSecurityBypass(t *testing.T) {
	guarded := []string{
		"internal/service/judge_autosync.go",
		"internal/service/memory_verify.go",
		"internal/service/remember_lock_siphon.go",
		"internal/memindex/epistemic.go",
	}
	for _, rel := range guarded {
		raw, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		txt := string(raw)
		if strings.Contains(txt, "isQuarantinedNotePath(") {
			t.Errorf("%s: forbidden isQuarantinedNotePath() governance bypass", rel)
		}
		if rel == "internal/memindex/epistemic.go" && strings.Contains(txt, `strings.HasPrefix(p, "soul/")`) {
			t.Errorf("%s: must never grant EpistemicOwnerAsserted based on soul/ path prefix", rel)
		}
		if rel == "internal/service/remember_lock_siphon.go" && strings.Contains(txt, `lowPath == "soul/evidence.md"`) {
			t.Errorf("%s: must never skip Secret Door harvesting based on caller Path", rel)
		}
	}
}

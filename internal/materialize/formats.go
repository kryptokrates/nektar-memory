package materialize

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	memory "github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
)

type freeNote struct {
	seq       int64
	relPath   string
	rawPath   string
	class     string
	level     int
	text      string
	eh16      string
	freshness string
	driftNote string
	coalesced bool
}

type compileEnv struct {
	mem    *memory.Service
	snap   *activeSnapshot
	req    Request
	format string
	res    *Result
}

func compileArtifacts(
	ctx context.Context,
	mem *memory.Service,
	snap *activeSnapshot,
	req Request,
	format string,
	res *Result,
) ([]renderedArtifact, error) {
	if format != "auto" && format != "md" && format != "obsidian" && format != "txt" && format != "llms-txt" {
		return nil, fmt.Errorf("materialize: unsupported format %q (expected auto|md|obsidian|txt|llms-txt)", format)
	}

	filterClean := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(req.FilterPath), "\\", "/"), "/")
	cenv := compileEnv{mem: mem, snap: snap, req: req, format: format, res: res}

	// 1. Reconstruct shattered Spine documents (`Class == "doc-spine"`).
	spineDocs, spineMemberPaths, err := reconstructSpineDocs(ctx, cenv, filterClean)
	if err != nil {
		return nil, err
	}

	// 2. Collect free-standing fragments (agent-verified fixes, decisions, user notes, spine-less sections).
	freeNotes, err := collectFreeStandingNotes(ctx, cenv, filterClean, spineMemberPaths)
	if err != nil {
		return nil, err
	}

	var out []renderedArtifact
	switch format {
	case "llms-txt":
		return renderLLMsTxtBundle(req.Space, spineDocs, freeNotes), nil
	case "txt":
		return renderPlainTextArtifacts(req.Space, filterClean, spineDocs, freeNotes), nil
	case "obsidian":
		out = renderObsidianArtifacts(req.Space, filterClean, spineDocs, freeNotes, req.ActiveRulesMD)
	case "md":
		out = renderMarkdownArtifacts(req.Space, filterClean, spineDocs, freeNotes, false)
	default: // "auto"
		out = append([]renderedArtifact(nil), spineDocs...)
		for _, fn := range freeNotes {
			target := fn.relPath
			if target == "" {
				target = fmt.Sprintf("memory/notes/note-%04d.md", fn.seq)
			}
			body := ensureTrailingLF(fn.text)
			out = append(out, renderedArtifact{relPath: target, content: []byte(body)})
		}
	}

	emitted := make(map[string]bool, len(out))
	for _, a := range out {
		emitted[strings.ToLower(a.relPath)] = true
	}
	out = append(out, collectBinaryTreeArtifacts(ctx, cenv, filterClean, emitted)...)
	sortArtifacts(out)
	return out, nil
}

func assembleSingleSpineDoc(ctx context.Context, cenv compileEnv, spine DocumentSpine) (renderedArtifact, error) {
	isMD := IsMarkdownFile(spine.RelPath, spine.MediaType) && cenv.format != "txt" && cenv.format != "llms-txt"
	env := lockResolveEnv{
		mem: cenv.mem, snap: cenv.snap, defaultSpace: cenv.req.Space, isMD: isMD, unseal: cenv.req.Unseal, res: cenv.res,
	}
	type activeSeg struct {
		body string
		sep  string
	}
	var segs []activeSeg
	for _, sl := range spine.Slots {
		slotFrag, exists := cenv.snap.byPath[sl.Path]
		if !exists {
			continue
		}
		slotText, decOK := cenv.mem.OpenLocalFragmentPreview(ctx, slotFrag)
		if !decOK {
			continue
		}
		resolved, lErr := resolveLockTokensInText(ctx, env, slotText)
		if lErr != nil {
			return renderedArtifact{}, lErr
		}
		if sl.SeparatorAfter != "" {
			resolved = strings.TrimRight(resolved, "\n")
		}
		segs = append(segs, activeSeg{body: resolved, sep: sl.SeparatorAfter})
	}
	var assembled bytes.Buffer
	for i, sg := range segs {
		assembled.WriteString(sg.body)
		if i+1 < len(segs) && sg.sep == "" {
			assembled.WriteByte('\n')
		} else {
			assembled.WriteString(sg.sep)
		}
	}
	targetRel := spine.RelPath
	if cenv.format == "txt" && IsMarkdownFile(targetRel, spine.MediaType) {
		ext := path.Ext(targetRel)
		targetRel = strings.TrimSuffix(targetRel, ext) + ".txt"
	}
	return renderedArtifact{relPath: targetRel, content: assembled.Bytes()}, nil
}

func reconstructSpineDocs(
	ctx context.Context,
	cenv compileEnv,
	filterClean string,
) ([]renderedArtifact, map[string]bool, error) {
	memberPaths := make(map[string]bool)
	var docs []renderedArtifact

	for _, f := range cenv.snap.activeOrdered {
		if strings.Contains(f.Path, "#slot_") || strings.Contains(f.Path, "#__lock_") || strings.HasSuffix(f.Path, "#__spine") {
			memberPaths[f.Path] = true
		}
		if f.Class != DocSpineClass {
			continue
		}
		memberPaths[f.Path] = true
		rawSpine, ok := cenv.mem.OpenLocalFragmentPreview(ctx, f)
		if !ok {
			continue
		}
		var spine DocumentSpine
		if json.Unmarshal([]byte(rawSpine), &spine) != nil || spine.Schema != SpineSchemaV1 {
			continue
		}
		for _, sl := range spine.Slots {
			memberPaths[sl.Path] = true
		}
		if filterClean != "" && !strings.EqualFold(spine.RelPath, filterClean) {
			continue
		}
		art, err := assembleSingleSpineDoc(ctx, cenv, spine)
		if err != nil {
			return nil, nil, err
		}
		docs = append(docs, art)
	}
	sortArtifacts(docs)
	return docs, memberPaths, nil
}

func resolveFreeNoteBody(
	ctx context.Context,
	env lockResolveEnv,
	f store.FragmentRecord,
	eh16 string,
) (string, bool, error) {
	if f.Level >= LockVaultLevel {
		if !env.unseal {
			env.res.RedactedLocks++
			return FormatRedactedPlaceholder(env.isMD, env.defaultSpace, f.Seq, eh16), true, nil
		}
		plain, ok := env.mem.OpenLocalFragmentPreview(ctx, f)
		if !ok {
			return "", false, fmt.Errorf("materialize: failed to decrypt locked note %s#%d", env.defaultSpace, f.Seq)
		}
		env.res.UnsealedLocks++
		return plain, true, nil
	}
	plain, ok := env.mem.OpenLocalFragmentPreview(ctx, f)
	if !ok {
		return "", false, nil
	}
	resolved, err := resolveLockTokensInText(ctx, env, plain)
	if err != nil {
		return "", false, err
	}
	return resolved, true, nil
}

func collectFreeStandingNotes(
	ctx context.Context,
	cenv compileEnv,
	filterClean string,
	spineMembers map[string]bool,
) ([]freeNote, error) {
	var notes []freeNote
	isMD := cenv.req.Format != "txt" && cenv.req.Format != "llms-txt"
	env := lockResolveEnv{
		mem: cenv.mem, snap: cenv.snap, defaultSpace: cenv.req.Space, isMD: isMD, unseal: cenv.req.Unseal, res: cenv.res,
	}
	for _, f := range cenv.snap.activeOrdered {
		if f.Class == DocSpineClass || f.Class == DocSlotClass {
			continue
		}
		if f.Class == LockVaultClass || isFragmentReferencedAsRefinedChild(f, cenv.snap) {
			continue
		}
		if f.Path != "" && spineMembers[f.Path] {
			continue
		}
		rel := cleanBaseNotePath(f.Path)
		if isBinaryAttachmentPath(rel) {
			continue
		}
		if filterClean != "" && !strings.EqualFold(rel, filterClean) {
			continue
		}
		eh16 := shortCiphertextEH(f.Ciphertext)
		body, ok, err := resolveFreeNoteBody(ctx, env, f, eh16)
		if err != nil {
			return nil, err
		}
		if !ok || isBinaryNotePayload(rel, body) {
			continue
		}
		body, err = appendRefinedChildLocks(ctx, env, f.Seq, body)
		if err != nil {
			return nil, err
		}
		freshStatus, driftNote := "", ""
		if cenv.req.FreshnessLookup != nil && f.Level < LockVaultLevel {
			freshStatus, driftNote = cenv.req.FreshnessLookup(ctx, cenv.req.Space, f.Seq)
		}
		notes = append(notes, freeNote{
			seq: f.Seq, relPath: rel, rawPath: f.Path, class: f.Class, level: f.Level,
			text: body, eh16: eh16, freshness: freshStatus, driftNote: driftNote,
		})
	}
	return coalesceFreeNotesByPath(notes), nil
}

func cleanBaseNotePath(raw string) string {
	rel := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"), "/")
	if idx := strings.IndexByte(rel, '#'); idx >= 0 {
		rel = rel[:idx]
	}
	return rel
}

func shortCiphertextEH(ct []byte) string {
	if len(ct) == 0 {
		return ""
	}
	full := core.ToHex(core.ComputeEH(ct))
	if len(full) > 16 {
		return full[:16]
	}
	return full
}

func renderMarkdownArtifacts(space, filterClean string, spineDocs []renderedArtifact, notes []freeNote, obsidianSyntax bool) []renderedArtifact {
	out := append([]renderedArtifact(nil), spineDocs...)
	for _, fn := range notes {
		rel := defaultNoteMDPath(fn)
		out = append(out, renderedArtifact{relPath: rel, content: []byte(formatNoteMarkdownWithFrontmatter(space, fn, obsidianSyntax))})
	}
	if filterClean == "" && (len(out) > 0) {
		out = append(out, renderedArtifact{relPath: "MEMORY.md", content: []byte(buildMOCMarkdown(space, spineDocs, notes, obsidianSyntax))})
	}
	sortArtifacts(out)
	return out
}

func renderObsidianArtifacts(space, filterClean string, spineDocs []renderedArtifact, notes []freeNote, rulesMD []byte) []renderedArtifact {
	out := renderMarkdownArtifacts(space, filterClean, spineDocs, notes, true)
	if filterClean == "" && len(out) > 0 {
		out = append(out,
			renderedArtifact{relPath: "_nektar/MEMORIES.base", content: buildObsidianBaseYAML(space)},
			renderedArtifact{relPath: "_nektar/MEMORY_MAP.canvas", content: buildObsidianCanvasJSON(space, spineDocs, notes)},
		)
	}
	if filterClean == "" && len(rulesMD) > 0 {
		out = append(out, renderedArtifact{relPath: "_nektar/ACTIVE_RULES.md", content: ensureTrailingLFBytes(rulesMD)})
	}
	sortArtifacts(out)
	return out
}

func renderPlainTextArtifacts(space, filterClean string, spineDocs []renderedArtifact, notes []freeNote) []renderedArtifact {
	out := append([]renderedArtifact(nil), spineDocs...)
	var indexLines []string
	indexLines = append(indexLines, fmt.Sprintf("NEKTAR MEMORY INDEX — %s (READ-ONLY PROJECTION)", space), "")
	for _, d := range spineDocs {
		indexLines = append(indexLines, fmt.Sprintf("- [doc] %s", d.relPath))
	}
	for _, fn := range notes {
		rel := fn.relPath
		if rel == "" {
			rel = fmt.Sprintf("memory/notes/note-%04d.txt", fn.seq)
		} else if ext := path.Ext(rel); ext == ".md" || ext == ".mdx" {
			rel = strings.TrimSuffix(rel, ext) + ".txt"
		} else if path.Ext(rel) == "" {
			rel += ".txt"
		}
		header := fmt.Sprintf("[Nektar %s#%d | class=%s | readonly=true]\n", space, fn.seq, noteClassOrDefault(fn.class))
		if fn.driftNote != "" {
			header += fn.driftNote + "\n"
		}
		out = append(out, renderedArtifact{relPath: rel, content: []byte(header + "\n" + ensureTrailingLF(fn.text))})
		indexLines = append(indexLines, fmt.Sprintf("- [%s#%d] %s (%s)", space, fn.seq, rel, noteClassOrDefault(fn.class)))
	}
	if filterClean == "" && len(out) > 0 {
		out = append(out, renderedArtifact{relPath: "MEMORY.txt", content: []byte(strings.Join(indexLines, "\n") + "\n")})
	}
	sortArtifacts(out)
	return out
}

func renderLLMsTxtBundle(space string, spineDocs []renderedArtifact, notes []freeNote) []renderedArtifact {
	var idx, full strings.Builder
	fmt.Fprintf(&idx, "# %s — Verified Nektar Memory\n\n> Deterministic read-only memory export from Nektar (`%s`). Locked Level-80 secrets are redacted.\n\n", space, space)
	fmt.Fprintf(&full, "# %s — Verified Nektar Memory (Full Context)\n\n", space)

	if len(spineDocs) > 0 {
		idx.WriteString("## Documents\n\n")
		for _, d := range spineDocs {
			fmt.Fprintf(&idx, "- [%s](%s)\n", d.relPath, d.relPath)
			fmt.Fprintf(&full, "---\n## Document: %s\n\n%s\n", d.relPath, ensureTrailingLF(string(d.content)))
		}
		idx.WriteByte('\n')
	}
	if len(notes) > 0 {
		idx.WriteString("## Verified Memories & Notes\n\n")
		for _, fn := range notes {
			rel := defaultNoteMDPath(fn)
			firstLine := firstSummaryLine(fn.text)
			fmt.Fprintf(&idx, "- [%s#%d](%s): %s\n", space, fn.seq, rel, firstLine)
			fmt.Fprintf(&full, "---\n## Memory %s#%d (%s)\n\n%s\n", space, fn.seq, noteClassOrDefault(fn.class), ensureTrailingLF(fn.text))
		}
	}
	return []renderedArtifact{
		{relPath: "llms.txt", content: []byte(ensureTrailingLF(idx.String()))},
		{relPath: "llms-full.txt", content: []byte(ensureTrailingLF(full.String()))},
	}
}

func defaultNoteMDPath(fn freeNote) string {
	rel := fn.relPath
	if rel == "" {
		return fmt.Sprintf("memory/notes/note-%04d.md", fn.seq)
	}
	if path.Ext(rel) == "" {
		return rel + ".md"
	}
	return rel
}

func formatNoteMarkdownWithFrontmatter(space string, fn freeNote, obsidianSyntax bool) string {
	body := strings.TrimSpace(fn.text)
	if strings.HasPrefix(body, "---\n") || fn.coalesced || fn.class == "plan-section" {
		return ensureTrailingLF(body)
	}
	var b strings.Builder
	b.WriteString("---\n")
	fmt.Fprintf(&b, "nektar_space: %q\n", space)
	fmt.Fprintf(&b, "nektar_seq: %d\n", fn.seq)
	fmt.Fprintf(&b, "nektar_class: %q\n", noteClassOrDefault(fn.class))
	if fn.freshness != "" {
		fmt.Fprintf(&b, "nektar_freshness: %q\n", fn.freshness)
	}
	b.WriteString("nektar_readonly: true\n")
	b.WriteString("---\n\n")
	if fn.driftNote != "" {
		if obsidianSyntax {
			fmt.Fprintf(&b, "> [!WARNING] Code Drift Detected\n> %s\n\n", strings.TrimSpace(fn.driftNote))
		} else {
			fmt.Fprintf(&b, "> **Code Drift Detected:** %s\n\n", strings.TrimSpace(fn.driftNote))
		}
	}
	b.WriteString(body)
	b.WriteByte('\n')
	return b.String()
}

func buildMOCMarkdown(space string, spineDocs []renderedArtifact, notes []freeNote, obsidianSyntax bool) string {
	var b strings.Builder
	b.WriteString("---\n")
	fmt.Fprintf(&b, "nektar_space: %q\n", space)
	b.WriteString("nektar_role: \"moc\"\n")
	b.WriteString("nektar_readonly: true\n")
	b.WriteString("---\n\n")
	fmt.Fprintf(&b, "# Memory Index — `%s`\n\n", space)
	if obsidianSyntax {
		b.WriteString("> [!INFO] Read-Only Projection from Nektar Fragments\n")
	} else {
		b.WriteString("> **Read-Only Projection from Nektar Fragments**\n")
	}
	b.WriteString("> Reconstructed deterministically from Nektar Memory fragments. Do not edit directly; update via Nektar / MCP or import changes with `nektar ingest`.\n\n")

	if len(spineDocs) > 0 {
		b.WriteString("## Reconstructed Documents\n\n")
		for _, d := range spineDocs {
			if obsidianSyntax {
				wiki := strings.TrimSuffix(d.relPath, path.Ext(d.relPath))
				fmt.Fprintf(&b, "- [[%s]] (`%s`)\n", wiki, d.relPath)
			} else {
				fmt.Fprintf(&b, "- [%s](%s)\n", d.relPath, d.relPath)
			}
		}
		b.WriteByte('\n')
	}
	if len(notes) > 0 {
		b.WriteString("## Atomic Memories & Verified Fixes\n\n")
		for _, fn := range notes {
			rel := defaultNoteMDPath(fn)
			badge := noteClassOrDefault(fn.class)
			if fn.freshness == "drifted" || fn.freshness == "stale" {
				badge += " · ⚠ " + fn.freshness
			}
			if obsidianSyntax {
				wiki := strings.TrimSuffix(rel, path.Ext(rel))
				fmt.Fprintf(&b, "- [[%s]] — `%s#%d` (%s): %s\n", wiki, space, fn.seq, badge, firstSummaryLine(fn.text))
			} else {
				fmt.Fprintf(&b, "- [%s](%s) — `%s#%d` (%s): %s\n", rel, rel, space, fn.seq, badge, firstSummaryLine(fn.text))
			}
		}
	}
	return b.String()
}

func firstSummaryLine(s string) string {
	for _, ln := range strings.Split(strings.TrimSpace(s), "\n") {
		t := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(ln), "#>-* "))
		if t == "" || t == "---" || strings.HasPrefix(t, "nektar_") {
			continue
		}
		if len(t) > 100 {
			return t[:97] + "..."
		}
		return t
	}
	return "(memory fragment)"
}

func noteClassOrDefault(v string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return "note"
}

func ensureTrailingLF(s string) string {
	if !strings.HasSuffix(s, "\n") {
		return s + "\n"
	}
	return s
}

func ensureTrailingLFBytes(b []byte) []byte {
	if len(b) == 0 || b[len(b)-1] == '\n' {
		return b
	}
	return append(append([]byte(nil), b...), '\n')
}

func sortArtifacts(a []renderedArtifact) {
	sort.Slice(a, func(i, j int) bool { return a[i].relPath < a[j].relPath })
}

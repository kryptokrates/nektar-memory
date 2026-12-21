package materialize

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"
)

func appendRefinedChildLocks(
	ctx context.Context,
	env lockResolveEnv,
	parentSeq int64,
	body string,
) (string, error) {
	if env.snap == nil {
		return body, nil
	}
	children := env.snap.refinedLocks[parentSeq]
	if len(children) == 0 {
		return body, nil
	}
	var b strings.Builder
	b.WriteString(strings.TrimRight(body, "\n"))
	for _, lk := range children {
		b.WriteString("\n\n")
		eh16 := shortCiphertextEH(lk.Ciphertext)
		if !env.unseal {
			env.res.RedactedLocks++
			b.WriteString(FormatRedactedPlaceholder(env.isMD, env.defaultSpace, lk.Seq, eh16))
			continue
		}
		plain, ok := env.mem.OpenLocalFragmentPreview(ctx, lk)
		if !ok {
			return "", fmt.Errorf("materialize: failed to decrypt refined lock %s#%d", env.defaultSpace, lk.Seq)
		}
		env.res.UnsealedLocks++
		syntax := LockSyntaxBracket
		if env.isMD {
			syntax = LockSyntaxMDCallout
		}
		b.WriteString(FormatUnsealedLock(syntax, plain))
	}
	return b.String(), nil
}

// coalesceFreeNotesByPath merges multiple spine-less `#section` fragments targeting the same file path
// (e.g. `PLAN.md#intro` + `PLAN.md#auth` + `PLAN.md#pricing`) in monotonic Seq order so no section overwrites another.
func coalesceFreeNotesByPath(notes []freeNote) []freeNote {
	if len(notes) <= 1 {
		return notes
	}
	idxByRel := make(map[string]int, len(notes))
	out := make([]freeNote, 0, len(notes))
	for _, fn := range notes {
		if fn.relPath == "" {
			out = append(out, fn)
			continue
		}
		key := strings.ToLower(fn.relPath)
		prevIdx, exists := idxByRel[key]
		if !exists {
			idxByRel[key] = len(out)
			out = append(out, fn)
			continue
		}
		merged := out[prevIdx]
		merged.text = strings.TrimRight(merged.text, "\n") + "\n\n" + strings.TrimLeft(fn.text, "\n")
		merged.coalesced = true
		if merged.driftNote == "" && fn.driftNote != "" {
			merged.driftNote = fn.driftNote
			merged.freshness = fn.freshness
		}
		out[prevIdx] = merged
	}
	return out
}

func collectBinaryTreeArtifacts(
	ctx context.Context,
	cenv compileEnv,
	filterClean string,
	emittedTextPaths map[string]bool,
) []renderedArtifact {
	if cenv.format == "txt" || cenv.format == "llms-txt" {
		return nil
	}
	branch := strings.TrimSpace(cenv.req.Branch)
	if branch == "" {
		branch = "main"
	}
	_, treeObj, blobs, err := cenv.mem.RepoTreeAuthorized(ctx, cenv.req.Space, branch, cenv.req.AtRef, cenv.req.Principal, false)
	if err != nil || treeObj == nil {
		return nil
	}
	entries, fErr := memrepo.FlattenTreeEntries(treeObj, nil)
	if fErr != nil {
		entries = treeObj.Entries
	}
	var out []renderedArtifact
	for _, e := range entries {
		cleanP := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(e.Path), "\\", "/"), "/")
		if cleanP == "" || emittedTextPaths[strings.ToLower(cleanP)] {
			continue
		}
		if filterClean != "" && !strings.EqualFold(cleanP, filterClean) {
			continue
		}
		if isTextLikeMediaType(e.MediaType, cleanP) {
			continue
		}
		b, ok := blobs[e.BlobHash]
		if !ok {
			continue
		}
		if b.Level >= LockVaultLevel && !cenv.req.Unseal {
			continue
		}
		rawBytes := resolveBinaryBlobBytes(ctx, cenv, b)
		if len(rawBytes) == 0 {
			continue
		}
		out = append(out, renderedArtifact{
			relPath:  cleanP,
			content:  rawBytes,
			isBinary: true,
		})
	}
	return out
}

func resolveBinaryBlobBytes(ctx context.Context, cenv compileEnv, b memrepo.BlobObject) []byte {
	if !b.Encrypted {
		return memrepo.ResolveBlobBytes(b, cenv.mem.Objects())
	}
	pt, ok := cenv.mem.OpenBlobAuthorized(ctx, b, cenv.req.Principal, false)
	if !ok {
		return nil
	}
	return pt
}

func isTextLikeMediaType(mediaType, relPath string) bool {
	if isBinaryAttachmentPath(relPath) {
		return false
	}
	mt := strings.ToLower(strings.TrimSpace(mediaType))
	if strings.HasPrefix(mt, "text/") || mt == "application/json" {
		return true
	}
	return IsMarkdownFile(relPath, mediaType) || strings.HasSuffix(strings.ToLower(relPath), ".txt")
}

func isBinaryAttachmentPath(relPath string) bool {
	switch strings.ToLower(path.Ext(relPath)) {
	case ".pdf", ".png", ".jpg", ".jpeg", ".webp", ".gif", ".docx", ".xlsx", ".pptx", ".epub", ".odt", ".rtf":
		return true
	default:
		return false
	}
}

func isBinaryNotePayload(relPath, body string) bool {
	return isBinaryAttachmentPath(relPath) || !utf8.ValidString(body)
}

func isFragmentReferencedAsRefinedChild(f store.FragmentRecord, snap *activeSnapshot) bool {
	if snap == nil || f.Level < LockVaultLevel {
		return false
	}
	for _, children := range snap.refinedLocks {
		for _, ch := range children {
			if ch.Seq == f.Seq {
				return true
			}
		}
	}
	return false
}

// buildObsidianBaseYAML emits an open-format Obsidian 1.9+ `.base` database view over Nektar's
// materialized frontmatter properties (`nektar_space`, `nektar_class`, `nektar_seq`, `nektar_freshness`).
func buildObsidianBaseYAML(space string) []byte {
	return fmt.Appendf(nil, `filters:
  and:
    - nektar_space == %q
views:
  - type: table
    name: Verified Nektar Memories (%s)
    order:
      - file.name
      - nektar_class
      - nektar_seq
      - nektar_freshness
`, space, space)
}

// buildObsidianCanvasJSON emits a standard JSON Canvas 1.0 (`https://jsoncanvas.org/spec/1.0/`)
// visual graph connecting `MEMORY.md` to materialized documents and verified memories in the Space.
func buildObsidianCanvasJSON(space string, spineDocs []renderedArtifact, notes []freeNote) []byte {
	type canvasNode struct {
		ID     string `json:"id"`
		Type   string `json:"type"`
		File   string `json:"file,omitempty"`
		Text   string `json:"text,omitempty"`
		X      int    `json:"x"`
		Y      int    `json:"y"`
		Width  int    `json:"width"`
		Height int    `json:"height"`
		Color  string `json:"color,omitempty"`
	}
	type canvasEdge struct {
		ID       string `json:"id"`
		FromNode string `json:"fromNode"`
		FromSide string `json:"fromSide"`
		ToNode   string `json:"toNode"`
		ToSide   string `json:"toSide"`
		Label    string `json:"label,omitempty"`
	}
	nodes := []canvasNode{{
		ID:     "hub-moc",
		Type:   "file",
		File:   "MEMORY.md",
		X:      0,
		Y:      0,
		Width:  360,
		Height: 220,
		Color:  "4",
	}}
	var edges []canvasEdge

	const maxCanvasItems = 24
	count := 0
	for i, d := range spineDocs {
		if count >= maxCanvasItems {
			break
		}
		nid := fmt.Sprintf("doc-%d", i+1)
		nodes = append(nodes, canvasNode{
			ID:     nid,
			Type:   "file",
			File:   d.relPath,
			X:      -460,
			Y:      i * 180,
			Width:  340,
			Height: 140,
			Color:  "5",
		})
		edges = append(edges, canvasEdge{
			ID:       "edge-" + nid,
			FromNode: "hub-moc",
			FromSide: "left",
			ToNode:   nid,
			ToSide:   "right",
			Label:    "doc",
		})
		count++
	}
	for i, fn := range notes {
		if count >= maxCanvasItems {
			break
		}
		nid := fmt.Sprintf("note-%d", fn.seq)
		col := "2"
		lbl := fn.class
		if fn.class == "work_proof" {
			col = "4"
			lbl = "verified"
		}
		nodes = append(nodes, canvasNode{
			ID:     nid,
			Type:   "file",
			File:   defaultNoteMDPath(fn),
			X:      480,
			Y:      i * 180,
			Width:  360,
			Height: 140,
			Color:  col,
		})
		edges = append(edges, canvasEdge{
			ID:       "edge-" + nid,
			FromNode: "hub-moc",
			FromSide: "right",
			ToNode:   nid,
			ToSide:   "left",
			Label:    lbl,
		})
		count++
	}
	_ = space
	raw, err := json.MarshalIndent(map[string]any{
		"nodes": nodes,
		"edges": edges,
	}, "", "  ")
	if err != nil {
		return []byte("{\"nodes\":[],\"edges\":[]}\n")
	}
	return append(raw, '\n')
}

package memindex

import (
	"context"
	"database/sql"
	"encoding/json"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
)

// GraphEdge represents a directed link from one note to another target stem/path or iLang constant.
type GraphEdge struct {
	SrcSeq    int64  `json:"srcSeq"`
	SrcPath   string `json:"srcPath,omitempty"`
	DstTarget string `json:"dstTarget"`
	RawTarget string `json:"rawTarget,omitempty"`
	DstSeq    int64  `json:"dstSeq,omitempty"`
	DstPath   string `json:"dstPath,omitempty"`
	Kind      string `json:"kind"` // wikilink | mdlink | ilang_ref
}

// ExtractedGraph captures deterministic links, tags, and aliases parsed from one Markdown note.
type ExtractedGraph struct {
	NormStem string
	NormPath string
	Aliases  []string
	Tags     []string
	Edges    []GraphEdge
}

// NoteGraphConnections lists outgoing links, incoming backlinks, and tags for a single note.
type NoteGraphConnections struct {
	Shard     string      `json:"shard"`
	Seq       int64       `json:"seq"`
	Path      string      `json:"path,omitempty"`
	Tags      []string    `json:"tags,omitempty"`
	Outgoing  []GraphEdge `json:"outgoing,omitempty"`
	Backlinks []GraphEdge `json:"backlinks,omitempty"`
}

// GraphNodeInput identifies an active head note when building a full Space knowledge graph.
type GraphNodeInput struct {
	Seq   int64  `json:"seq"`
	Path  string `json:"path,omitempty"`
	Title string `json:"title,omitempty"`
}

// GraphNodeSummary summarizes one node in a Space knowledge graph.
type GraphNodeSummary struct {
	Seq           int64    `json:"seq"`
	Path          string   `json:"path,omitempty"`
	Title         string   `json:"title,omitempty"`
	Tags          []string `json:"tags,omitempty"`
	OutgoingCount int      `json:"outgoingCount"`
	BacklinkCount int      `json:"backlinkCount"`
}

// TagCount summarizes tag frequency across active Space notes.
type TagCount struct {
	Tag   string `json:"tag"`
	Count int    `json:"count"`
}

// SpaceGraphReport summarizes the portable Markdown link graph (`[[wikilinks]]` and `[label](path.md)`) for a Space.
type SpaceGraphReport struct {
	Space           string             `json:"space"`
	Nodes           []GraphNodeSummary `json:"nodes"`
	Edges           []GraphEdge        `json:"edges"`
	Tags            []TagCount         `json:"tags,omitempty"`
	UnresolvedLinks []GraphEdge        `json:"unresolvedLinks,omitempty"`
	OrphanSeqs      []int64            `json:"orphanSeqs,omitempty"`
}

var (
	reWikiLink     = regexp.MustCompile(`(!?)\[\[([^\[\]\r\n]+)\]\]`)
	reMDLink       = regexp.MustCompile(`(!?)\[([^\[\]\r\n]*)\]\(([^()\r\n]+)\)`)
	reInlineTag    = regexp.MustCompile(`(?:^|[\s(])#([A-Za-z][A-Za-z0-9_/-]{1,48})\b`)
	reFragRef      = regexp.MustCompile(`\b([a-zA-Z0-9][a-zA-Z0-9_/-]{0,63})#(\d+)\b`)
	reEdgeTokens   = regexp.MustCompile(`[\s,;]+`)
	reSlugNonAln   = regexp.MustCompile(`[^a-z0-9/]+`)
	reHTMLLockSpan = regexp.MustCompile(`(?is)<!--\s*nektar:lock\b[^>]*-->.*?<!--\s*/nektar:lock\s*-->`)
	reTagLockSpan  = regexp.MustCompile(`(?is)\[\s*(?:LOCK|ONLY-ME)\s*\].*?\[\s*/(?:LOCK|ONLY-ME)\s*\]`)
)

var binaryAssetExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
	".svg": true, ".pdf": true, ".mp4": true, ".mp3": true, ".zip": true,
}

// NormalizeGraphTarget normalizes a wikilink target, alias, or relative Markdown path into a canonical lookup key.
func NormalizeGraphTarget(raw string) string {
	s := strings.TrimSpace(filepath.ToSlash(raw))
	if s == "" {
		return ""
	}
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.IndexByte(s, '|'); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "./")
	s = strings.TrimPrefix(s, "/")
	low := strings.ToLower(s)
	low = strings.TrimSuffix(low, ".md")
	low = strings.TrimSuffix(low, ".markdown")
	low = strings.ReplaceAll(low, "_", "-")
	low = strings.ReplaceAll(low, " ", "-")
	low = reSlugNonAln.ReplaceAllString(low, "-")
	low = strings.Trim(low, "-/")
	for strings.Contains(low, "--") {
		low = strings.ReplaceAll(low, "--", "-")
	}
	return low
}

// NormalizeGraphStem returns the basename-only normalized stem for bare-[[Title]] resolution.
func NormalizeGraphStem(raw string) string {
	norm := NormalizeGraphTarget(raw)
	if norm == "" {
		return ""
	}
	if idx := strings.LastIndexByte(norm, '/'); idx >= 0 {
		return strings.Trim(norm[idx+1:], "-")
	}
	return norm
}

func stripFrontmatterAndCollectMeta(raw string) (body string, tags []string, aliases []string) {
	norm := strings.ReplaceAll(strings.TrimPrefix(raw, "\xef\xbb\xbf"), "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != "---" {
		return norm, nil, nil
	}
	endIdx := -1
	var activeListKey string
	for i := 1; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		if t == "---" {
			endIdx = i
			break
		}
		if strings.HasPrefix(t, "- ") && activeListKey != "" {
			item := strings.Trim(strings.TrimSpace(t[2:]), `"'`)
			if item != "" {
				switch activeListKey {
				case "tags":
					tags = append(tags, strings.ToLower(strings.TrimPrefix(item, "#")))
				case "aliases":
					aliases = append(aliases, item)
				}
			}
			continue
		}
		k, v, ok := strings.Cut(t, ":")
		if !ok {
			activeListKey = ""
			continue
		}
		keyLow := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		if keyLow != "tags" && keyLow != "tag" && keyLow != "aliases" && keyLow != "alias" {
			activeListKey = ""
			continue
		}
		if val == "" {
			if keyLow == "tag" || keyLow == "tags" {
				activeListKey = "tags"
			} else {
				activeListKey = "aliases"
			}
			continue
		}
		activeListKey = ""
		val = strings.TrimPrefix(strings.TrimSuffix(val, "]"), "[")
		for part := range strings.SplitSeq(val, ",") {
			clean := strings.Trim(strings.TrimSpace(part), `"'`)
			if clean == "" {
				continue
			}
			if keyLow == "tag" || keyLow == "tags" {
				tags = append(tags, strings.ToLower(strings.TrimPrefix(clean, "#")))
			} else {
				aliases = append(aliases, clean)
			}
		}
	}
	if endIdx < 0 {
		return norm, nil, nil
	}
	return strings.Join(lines[endIdx+1:], "\n"), tags, aliases
}

// stripFencesAndLockedCallouts removes fenced code blocks, HTML `<!-- nektar:lock -->` spans,
// inline `[LOCK]...[/LOCK]` spans, and `> [!LOCK]` / `> [!LOCKED]` / `> [!ONLY-ME]` callout blocks
// so code literals and encrypted private blocks never leak into graph edges, tags, or session summaries.
func stripFencesAndLockedCallouts(body string) []string {
	cleaned := reHTMLLockSpan.ReplaceAllString(body, "")
	cleaned = reTagLockSpan.ReplaceAllString(cleaned, "")
	lines := strings.Split(cleaned, "\n")
	out := make([]string, 0, len(lines))
	inFence := false
	fenceMarker := ""
	inLockCallout := false

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			marker := trimmed[:3]
			if !inFence {
				inFence = true
				fenceMarker = marker
			} else if marker == fenceMarker {
				inFence = false
				fenceMarker = ""
			}
			continue
		}
		if inFence {
			continue
		}
		if after, ok := strings.CutPrefix(trimmed, ">"); ok {
			inner := strings.TrimSpace(after)
			up := strings.ToUpper(inner)
			if strings.HasPrefix(up, "[!LOCK]") || strings.HasPrefix(up, "[!LOCK ") ||
				strings.HasPrefix(up, "[!LOCKED]") || strings.HasPrefix(up, "[!LOCKED ") ||
				strings.HasPrefix(up, "[!ONLY-ME]") || strings.HasPrefix(up, "[!ONLY-ME ") {
				inLockCallout = true
				continue
			}
			if inLockCallout {
				continue
			}
		} else if inLockCallout {
			inLockCallout = false
		}
		out = append(out, line)
	}
	return out
}

// ExtractMarkdownGraph deterministically parses wikilinks, relative Markdown links, #tags, frontmatter
// aliases/tags, and iLang why:/used_by: edges from a single note.
func ExtractMarkdownGraph(relPath, raw string) ExtractedGraph {
	cleanPath := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(relPath)), "./")
	body, fmTags, fmAliases := stripFrontmatterAndCollectMeta(raw)
	safeLines := stripFencesAndLockedCallouts(body)

	tagSeen := make(map[string]bool)
	var tags []string
	addTag := func(t string) {
		t = strings.ToLower(strings.Trim(strings.TrimSpace(t), "#/"))
		if len(t) < 2 || len(t) > 48 || tagSeen[t] {
			return
		}
		tagSeen[t] = true
		tags = append(tags, t)
	}
	for _, t := range fmTags {
		addTag(t)
	}

	aliasSeen := make(map[string]bool)
	var aliases []string
	addAlias := func(a string) {
		n := NormalizeGraphStem(a)
		if n == "" || aliasSeen[n] {
			return
		}
		aliasSeen[n] = true
		aliases = append(aliases, n)
	}
	for _, a := range fmAliases {
		addAlias(a)
	}

	edgeSeen := make(map[string]bool)
	var edges []GraphEdge
	addEdge := func(dstNorm, rawTarget, kind string) {
		if dstNorm == "" {
			return
		}
		key := kind + "\x00" + dstNorm
		if edgeSeen[key] {
			return
		}
		edgeSeen[key] = true
		edges = append(edges, GraphEdge{
			SrcPath:   cleanPath,
			DstTarget: dstNorm,
			RawTarget: strings.TrimSpace(rawTarget),
			Kind:      kind,
		})
	}

	baseDir := ""
	if cleanPath != "" && strings.Contains(cleanPath, "/") {
		baseDir = path.Dir(cleanPath)
	}

	for _, line := range safeLines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		// Extract first H1 heading as an implicit title alias so `[[Note Title]]` resolves cleanly.
		if strings.HasPrefix(trimmed, "# ") {
			addAlias(strings.TrimSpace(trimmed[2:]))
		}

		// 1. iLang provenance block edges (`::FACT{key:...|why:...|used_by:...}`).
		if strings.HasPrefix(trimmed, "::") {
			if blk, err := core.ParseProvenanceBlock(trimmed); err == nil {
				if fk := strings.TrimSpace(blk.KV["key"]); fk != "" {
					addAlias(fk)
				}
				for _, field := range []string{"why", "used_by"} {
					val := strings.TrimSpace(blk.KV[field])
					if val == "" || strings.EqualFold(val, "none") {
						continue
					}
					for _, tok := range reEdgeTokens.Split(val, -1) {
						tok = strings.TrimPrefix(strings.TrimSpace(tok), "@")
						if tok != "" && !strings.EqualFold(tok, "none") {
							addEdge(NormalizeGraphTarget(tok), tok, "ilang_ref")
						}
					}
				}
			}
		}

		// 2. Portable `[[WikiLinks]]` and `[[Target#Section|Alias]]`.
		for _, m := range reWikiLink.FindAllStringSubmatch(line, -1) {
			inner := strings.TrimSpace(m[2])
			targetPart, _, _ := strings.Cut(inner, "|")
			targetPart, _, _ = strings.Cut(targetPart, "#")
			targetPart = strings.TrimSpace(targetPart)
			if targetPart == "" || binaryAssetExts[strings.ToLower(path.Ext(targetPart))] {
				continue
			}
			addEdge(NormalizeGraphTarget(targetPart), targetPart, "wikilink")
		}

		// 3. Standard relative Markdown links `[Label](path/to/doc.md)`.
		for _, m := range reMDLink.FindAllStringSubmatch(line, -1) {
			href := strings.TrimSpace(m[3])
			low := strings.ToLower(href)
			if m[1] == "!" || href == "" || strings.HasPrefix(href, "#") || strings.HasPrefix(low, "http://") ||
				strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "mailto:") || strings.HasPrefix(low, "nektar://") || strings.HasPrefix(low, "file://") {
				continue
			}
			hrefPath, _, _ := strings.Cut(href, "#")
			hrefPath = strings.TrimSpace(hrefPath)
			ext := strings.ToLower(path.Ext(hrefPath))
			if hrefPath == "" || (ext != "" && ext != ".md" && ext != ".markdown") {
				continue
			}
			resolved := hrefPath
			if baseDir != "" && !strings.HasPrefix(hrefPath, "/") {
				resolved = path.Clean(path.Join(baseDir, hrefPath))
			}
			if !strings.HasPrefix(resolved, "..") {
				addEdge(NormalizeGraphTarget(resolved), hrefPath, "mdlink")
			}
		}

		// 4. Direct fragment references (`space#seq`) take priority over stem collisions.
		for _, m := range reFragRef.FindAllStringSubmatch(line, -1) {
			if seqNum, pErr := strconv.ParseInt(m[2], 10, 64); pErr == nil && seqNum > 0 {
				addEdge("seq:"+m[2], m[1]+"#"+m[2], "fragment_ref")
			}
		}

		// 5. Inline `#tags` (skipping Markdown headings `# ...`).
		if !strings.HasPrefix(trimmed, "#") {
			for _, m := range reInlineTag.FindAllStringSubmatch(line, -1) {
				addTag(m[1])
			}
		}
	}

	sort.Strings(tags)
	sort.Strings(aliases)
	return ExtractedGraph{
		NormStem: NormalizeGraphStem(cleanPath),
		NormPath: NormalizeGraphTarget(cleanPath),
		Aliases:  aliases,
		Tags:     tags,
		Edges:    edges,
	}
}

func deleteFragmentGraphTx(ctx context.Context, tx *sql.Tx, shard string, seq int64) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM memory_edges WHERE shard = ? AND src_seq = ?`, shard, seq); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM memory_tags WHERE shard = ? AND seq = ?`, shard, seq); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM memory_node_meta WHERE shard = ? AND seq = ?`, shard, seq)
	return err
}

func indexFragmentGraphTx(ctx context.Context, tx *sql.Tx, shard string, seq int64, relPath, body string) error {
	if err := deleteFragmentGraphTx(ctx, tx, shard, seq); err != nil {
		return err
	}
	g := ExtractMarkdownGraph(relPath, body)
	aliasesJSON, _ := json.Marshal(g.Aliases)
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO memory_node_meta(shard, seq, path, norm_stem, norm_path, aliases) VALUES (?, ?, ?, ?, ?, ?)`,
		shard, seq, strings.TrimSpace(filepath.ToSlash(relPath)), g.NormStem, g.NormPath, string(aliasesJSON),
	); err != nil {
		return err
	}
	for _, t := range g.Tags {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO memory_tags(shard, seq, tag) VALUES (?, ?, ?)`, shard, seq, t); err != nil {
			return err
		}
	}
	for _, e := range g.Edges {
		if e.DstTarget == "" || e.DstTarget == g.NormPath || (g.NormStem != "" && e.DstTarget == g.NormStem && !strings.Contains(e.DstTarget, "/")) {
			continue // skip self-loops
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO memory_edges(shard, src_seq, src_path, dst_target, raw_target, edge_kind)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			shard, seq, e.SrcPath, e.DstTarget, e.RawTarget, e.Kind,
		); err != nil {
			return err
		}
	}
	return nil
}

type nodeMetaRow struct {
	seq      int64
	path     string
	normStem string
	normPath string
	aliases  []string
}

func (idx *Index) loadShardNodeLookup(ctx context.Context, shard string) (byKey map[string]nodeMetaRow, bySeq map[int64]nodeMetaRow, err error) {
	byKey = make(map[string]nodeMetaRow)
	bySeq = make(map[int64]nodeMetaRow)
	if idx == nil || idx.db == nil {
		return byKey, bySeq, nil
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()

	// Order ascending by seq so newer note revisions take precedence on stem/alias collisions.
	rows, qErr := rdb.QueryContext(ctx,
		`SELECT seq, path, norm_stem, norm_path, aliases FROM memory_node_meta WHERE shard = ? ORDER BY seq ASC`,
		strings.TrimSpace(shard))
	if qErr != nil {
		return nil, nil, qErr
	}
	defer rows.Close()
	for rows.Next() {
		var r nodeMetaRow
		var alJSON string
		if rows.Scan(&r.seq, &r.path, &r.normStem, &r.normPath, &alJSON) != nil {
			continue
		}
		_ = json.Unmarshal([]byte(alJSON), &r.aliases)
		bySeq[r.seq] = r
		if r.normPath != "" {
			byKey[r.normPath] = r
		}
		if r.normStem != "" {
			byKey[r.normStem] = r
		}
		for _, a := range r.aliases {
			if a != "" {
				byKey[a] = r
			}
		}
	}
	return byKey, bySeq, rows.Err()
}

// resolveTargetToNode resolves direct seq: targets first, falling back to normalized path/stem/alias.
func resolveTargetToNode(dstTarget string, byKey map[string]nodeMetaRow, bySeq ...map[int64]nodeMetaRow) (nodeMetaRow, bool) {
	if s, ok := strings.CutPrefix(dstTarget, "seq:"); ok && len(bySeq) > 0 && bySeq[0] != nil {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			if r, exists := bySeq[0][n]; exists {
				return r, true
			}
		}
	}
	if r, ok := byKey[dstTarget]; ok {
		return r, true
	}
	if stem := NormalizeGraphStem(dstTarget); stem != "" {
		r, ok := byKey[stem]
		return r, ok
	}
	return nodeMetaRow{}, false
}

// Neighbors1Hop returns up to limit distinct 1-hop outgoing or incoming (backlink) neighbor seqs for seedSeqs.
func (idx *Index) Neighbors1Hop(ctx context.Context, shard string, seedSeqs []int64, limit int) ([]int64, error) {
	if idx == nil || idx.db == nil || len(seedSeqs) == 0 || strings.TrimSpace(shard) == "" {
		return nil, nil
	}
	if limit <= 0 {
		limit = 8
	}
	byKey, bySeq, err := idx.loadShardNodeLookup(ctx, shard)
	if err != nil || len(bySeq) == 0 {
		return nil, err
	}

	seedSet := make(map[int64]bool, len(seedSeqs))
	seedTargets := make(map[string]bool)
	for _, s := range seedSeqs {
		seedSet[s] = true
		if meta, ok := bySeq[s]; ok {
			if meta.normPath != "" {
				seedTargets[meta.normPath] = true
			}
			if meta.normStem != "" {
				seedTargets[meta.normStem] = true
			}
			for _, a := range meta.aliases {
				if a != "" {
					seedTargets[a] = true
				}
			}
		}
	}

	rdb, unlock := idx.db.ReadConn()
	defer unlock()
	rows, err := rdb.QueryContext(ctx,
		`SELECT src_seq, dst_target FROM memory_edges WHERE shard = ? ORDER BY src_seq DESC`, strings.TrimSpace(shard))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	seen := make(map[int64]bool)
	var neighbors []int64
	addNeighbor := func(seq int64) {
		if seq <= 0 || seedSet[seq] || seen[seq] {
			return
		}
		seen[seq] = true
		neighbors = append(neighbors, seq)
	}

	for rows.Next() {
		var srcSeq int64
		var dstTarget string
		if rows.Scan(&srcSeq, &dstTarget) != nil {
			continue
		}
		// Outgoing from seed -> resolved target seq.
		if seedSet[srcSeq] {
			if dstNode, ok := resolveTargetToNode(dstTarget, byKey, bySeq); ok {
				addNeighbor(dstNode.seq)
			}
		}
		// Incoming backlink to seed -> srcSeq.
		if seedTargets[dstTarget] || seedTargets[NormalizeGraphStem(dstTarget)] {
			addNeighbor(srcSeq)
		}
		if len(neighbors) >= limit {
			break
		}
	}
	return neighbors, rows.Err()
}

// NoteLinksAndBacklinks returns the tags, outgoing links, and incoming backlinks for one note.
func (idx *Index) NoteLinksAndBacklinks(ctx context.Context, shard string, seq int64, relPath string) (*NoteGraphConnections, error) {
	sh := strings.TrimSpace(shard)
	res := &NoteGraphConnections{Shard: sh, Seq: seq, Path: relPath}
	if idx == nil || idx.db == nil || sh == "" || seq <= 0 {
		return res, nil
	}
	byKey, bySeq, err := idx.loadShardNodeLookup(ctx, sh)
	if err != nil {
		return res, err
	}
	myTargets := make(map[string]bool)
	if meta, ok := bySeq[seq]; ok {
		if res.Path == "" {
			res.Path = meta.path
		}
		if meta.normPath != "" {
			myTargets[meta.normPath] = true
		}
		if meta.normStem != "" {
			myTargets[meta.normStem] = true
		}
		for _, a := range meta.aliases {
			if a != "" {
				myTargets[a] = true
			}
		}
	} else if relPath != "" {
		if np := NormalizeGraphTarget(relPath); np != "" {
			myTargets[np] = true
		}
		if ns := NormalizeGraphStem(relPath); ns != "" {
			myTargets[ns] = true
		}
	}

	rdb, unlock := idx.db.ReadConn()
	defer unlock()

	tagRows, tErr := rdb.QueryContext(ctx, `SELECT tag FROM memory_tags WHERE shard = ? AND seq = ? ORDER BY tag ASC`, sh, seq)
	if tErr == nil {
		defer tagRows.Close()
		for tagRows.Next() {
			var t string
			if tagRows.Scan(&t) == nil {
				res.Tags = append(res.Tags, t)
			}
		}
		if err := tagRows.Err(); err != nil {
			return res, err
		}
	}

	edgeRows, eErr := rdb.QueryContext(ctx,
		`SELECT src_seq, src_path, dst_target, raw_target, edge_kind FROM memory_edges WHERE shard = ? ORDER BY src_seq DESC`, sh)
	if eErr != nil {
		return res, eErr
	}
	defer edgeRows.Close()

	for edgeRows.Next() {
		var e GraphEdge
		if edgeRows.Scan(&e.SrcSeq, &e.SrcPath, &e.DstTarget, &e.RawTarget, &e.Kind) != nil {
			continue
		}
		if dstNode, ok := resolveTargetToNode(e.DstTarget, byKey, bySeq); ok {
			e.DstSeq = dstNode.seq
			e.DstPath = dstNode.path
		}
		if e.SrcSeq == seq {
			res.Outgoing = append(res.Outgoing, e)
		} else if e.DstSeq == seq || myTargets[e.DstTarget] || myTargets[NormalizeGraphStem(e.DstTarget)] {
			res.Backlinks = append(res.Backlinks, e)
		}
	}
	return res, edgeRows.Err()
}

// BuildSpaceGraph constructs the active knowledge graph (nodes, resolved edges, tags, unresolved links, and orphans)
// filtered strictly to activeNotes on the current Space branch.
func (idx *Index) BuildSpaceGraph(ctx context.Context, shard string, activeNotes []GraphNodeInput) (*SpaceGraphReport, error) {
	sh := strings.TrimSpace(shard)
	rep := &SpaceGraphReport{
		Space: sh,
		Nodes: make([]GraphNodeSummary, 0, len(activeNotes)),
		Edges: []GraphEdge{},
	}
	if idx == nil || idx.db == nil || sh == "" || len(activeNotes) == 0 {
		return rep, nil
	}

	activeMap := make(map[int64]GraphNodeInput, len(activeNotes))
	for _, n := range activeNotes {
		activeMap[n.Seq] = n
	}

	_, allBySeq, err := idx.loadShardNodeLookup(ctx, sh)
	if err != nil {
		return nil, err
	}
	// Build lookup strictly over active head notes so superseded/deleted revisions do not attract edges.
	activeByKey := make(map[string]nodeMetaRow, len(activeNotes)*2)
	activeBySeq := make(map[int64]nodeMetaRow, len(activeNotes))
	sortedActive := make([]GraphNodeInput, len(activeNotes))
	copy(sortedActive, activeNotes)
	sort.Slice(sortedActive, func(i, j int) bool { return sortedActive[i].Seq < sortedActive[j].Seq })
	for _, n := range sortedActive {
		meta, ok := allBySeq[n.Seq]
		if !ok {
			meta = nodeMetaRow{
				seq:      n.Seq,
				path:     n.Path,
				normStem: NormalizeGraphStem(n.Path),
				normPath: NormalizeGraphTarget(n.Path),
			}
		}
		activeBySeq[meta.seq] = meta
		if meta.normPath != "" {
			activeByKey[meta.normPath] = meta
		}
		if meta.normStem != "" {
			activeByKey[meta.normStem] = meta
		}
		for _, a := range meta.aliases {
			if a != "" {
				activeByKey[a] = meta
			}
		}
	}

	rdb, unlock := idx.db.ReadConn()
	defer unlock()

	// Collect tags for active notes.
	nodeTags := make(map[int64][]string, len(activeNotes))
	tagFreq := make(map[string]int)
	tRows, tErr := rdb.QueryContext(ctx, `SELECT seq, tag FROM memory_tags WHERE shard = ? ORDER BY tag ASC`, sh)
	if tErr == nil {
		defer tRows.Close()
		for tRows.Next() {
			var seq int64
			var tag string
			if tRows.Scan(&seq, &tag) == nil && activeMap[seq].Seq > 0 {
				nodeTags[seq] = append(nodeTags[seq], tag)
				tagFreq[tag]++
			}
		}
		if err := tRows.Err(); err != nil {
			return nil, err
		}
	}

	outCount := make(map[int64]int, len(activeNotes))
	inCount := make(map[int64]int, len(activeNotes))

	eRows, eErr := rdb.QueryContext(ctx,
		`SELECT src_seq, src_path, dst_target, raw_target, edge_kind FROM memory_edges WHERE shard = ? ORDER BY src_seq ASC, dst_target ASC`, sh)
	if eErr != nil {
		return nil, eErr
	}
	defer eRows.Close()

	for eRows.Next() {
		var e GraphEdge
		if eRows.Scan(&e.SrcSeq, &e.SrcPath, &e.DstTarget, &e.RawTarget, &e.Kind) != nil {
			continue
		}
		if activeMap[e.SrcSeq].Seq == 0 {
			continue
		}
		outCount[e.SrcSeq]++
		if dstNode, ok := resolveTargetToNode(e.DstTarget, activeByKey, activeBySeq); ok && dstNode.seq != e.SrcSeq {
			e.DstSeq = dstNode.seq
			e.DstPath = dstNode.path
			inCount[dstNode.seq]++
			rep.Edges = append(rep.Edges, e)
		} else if e.Kind != "ilang_ref" {
			rep.UnresolvedLinks = append(rep.UnresolvedLinks, e)
		}
	}
	if err := eRows.Err(); err != nil {
		return nil, err
	}

	for _, n := range activeNotes {
		oc := outCount[n.Seq]
		ic := inCount[n.Seq]
		rep.Nodes = append(rep.Nodes, GraphNodeSummary{
			Seq:           n.Seq,
			Path:          n.Path,
			Title:         n.Title,
			Tags:          nodeTags[n.Seq],
			OutgoingCount: oc,
			BacklinkCount: ic,
		})
		if oc == 0 && ic == 0 {
			rep.OrphanSeqs = append(rep.OrphanSeqs, n.Seq)
		}
	}

	for tag, cnt := range tagFreq {
		rep.Tags = append(rep.Tags, TagCount{Tag: tag, Count: cnt})
	}
	sort.Slice(rep.Tags, func(i, j int) bool {
		if rep.Tags[i].Count != rep.Tags[j].Count {
			return rep.Tags[i].Count > rep.Tags[j].Count
		}
		return rep.Tags[i].Tag < rep.Tags[j].Tag
	})
	return rep, nil
}

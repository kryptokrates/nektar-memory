package memindex

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// CodeAnchor represents one deterministic code-level link extracted from a note or workspace
// (file path, module directory, basename, or CamelCase/snake_case/dotted code identifier).
type CodeAnchor struct {
	Kind   string  `json:"kind"` // "file" | "dir" | "module" | "base" | "symbol"
	Key    string  `json:"key"`
	Weight float64 `json:"weight"`
}

var (
	reCodeFilePath = regexp.MustCompile(`(?i)(?:^|[\s` + "`" + `"'(<\[:])([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+\.[A-Za-z0-9]{1,8})\b`)
	reBareFileExt  = regexp.MustCompile(`(?i)(?:^|[\s` + "`" + `"'(<\[:])([A-Za-z0-9_-]{3,48}\.(?:go|ts|tsx|js|jsx|mjs|cjs|py|rs|java|kt|rb|php|cs|cpp|cc|c|h|hpp|sql|sh|ps1|ilang|mg|proto|svelte|vue|yaml|yml|toml))\b`)
	reBacktickSym  = regexp.MustCompile("`([A-Za-z_][A-Za-z0-9_.:/-]{2,64})`")
	reDottedSym    = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]{1,32}\.[A-Za-z_][A-Za-z0-9_]{1,32})\b`)
	reSnakeSym     = regexp.MustCompile(`\b([a-zA-Z]{2,24}(?:_[a-zA-Z0-9]{2,24})+)\b`)
	reWordIdent    = regexp.MustCompile(`\b([A-Za-z][A-Za-z0-9]{3,56})\b`)
)

var knownCodeExts = map[string]bool{
	".go": true, ".ts": true, ".tsx": true, ".js": true, ".jsx": true, ".mjs": true, ".cjs": true,
	".py": true, ".rs": true, ".java": true, ".kt": true, ".rb": true, ".php": true, ".cs": true,
	".cpp": true, ".cc": true, ".c": true, ".h": true, ".hpp": true, ".sql": true, ".sh": true,
	".ps1": true, ".ilang": true, ".mg": true, ".proto": true, ".svelte": true, ".vue": true,
	".yaml": true, ".yml": true, ".toml": true,
}

var genericTopDirs = map[string]bool{
	"internal": true, "pkg": true, "cmd": true, "src": true, "lib": true, "app": true,
	"apps": true, "packages": true, "services": true, "test": true, "tests": true,
	"docs": true, "doc": true, "scripts": true, "vendor": true, "memory": true,
	"notes": true, "sessions": true, ".git": true, ".github": true,
}

var genericFileStems = map[string]bool{
	"main": true, "index": true, "init": true, "test": true, "tests": true,
	"util": true, "utils": true, "helper": true, "helpers": true, "common": true,
	"types": true, "type": true, "model": true, "models": true, "config": true,
	"server": true, "client": true, "service": true, "handler": true, "handlers": true,
	"app": true, "doc": true, "readme": true, "errors": true, "const": true,
}

var stopSymbolTokens = map[string]bool{
	"http": true, "https": true, "json": true, "true": true, "false": true, "null": true,
	"none": true, "todo": true, "note": true, "lock": true, "locked": true, "file": true,
	"string": true, "error": true, "context": true, "background": true,
}

func isSyntheticNotePath(clean string) bool {
	low := strings.ToLower(strings.TrimPrefix(clean, "./"))
	return strings.HasPrefix(low, "memory/") ||
		strings.HasPrefix(low, "notes/") ||
		strings.HasPrefix(low, "sessions/") ||
		strings.HasSuffix(low, ".md") ||
		strings.HasSuffix(low, ".markdown")
}

func isCamelOrPascalMultiHump(word string) bool {
	if len(word) < 5 {
		return false
	}
	hasLower := false
	upperTransitions := 0
	prevUpper := false
	for i, r := range word {
		isUp := unicode.IsUpper(r)
		isLow := unicode.IsLower(r)
		if isLow {
			hasLower = true
		}
		if isUp && (i > 0 && !prevUpper) {
			upperTransitions++
		}
		if i == 0 && isUp {
			upperTransitions++
		}
		prevUpper = isUp
	}
	return hasLower && upperTransitions >= 2
}

// SplitCodeIdentifier splits CamelCase, PascalCase, snake_case, kebab-case, and dotted identifiers
// into lowercase semantic sub-tokens (e.g. "HandleWebhook" -> ["handle", "webhook"]).
func SplitCodeIdentifier(ident string) []string {
	var parts []string
	var cur strings.Builder
	runes := []rune(ident)
	flush := func() {
		if cur.Len() > 0 {
			s := strings.ToLower(cur.String())
			if len(s) >= 2 {
				parts = append(parts, s)
			}
			cur.Reset()
		}
	}
	for i, r := range runes {
		if r == '_' || r == '-' || r == '.' || r == '/' || r == ':' {
			flush()
			continue
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if i > 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			nextLow := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLow) {
				flush()
			}
		}
		cur.WriteRune(r)
	}
	flush()
	return parts
}

func normalizeRepoCodePath(raw string) string {
	s := strings.TrimSpace(filepath.ToSlash(raw))
	s = strings.Trim(s, "`\"'()[]<>:;,. ")
	s = strings.TrimPrefix(s, "./")
	s = strings.TrimPrefix(s, "/")
	if idx := strings.IndexAny(s, "#?"); idx >= 0 {
		s = s[:idx]
	}
	// Strip `:line` suffixes like `internal/payments/webhook.go:42`.
	if colon := strings.LastIndexByte(s, ':'); colon > 1 {
		tail := s[colon+1:]
		allDigits := len(tail) > 0
		for _, r := range tail {
			if r < '0' || r > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			s = s[:colon]
		}
	}
	if s == "" || strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		return ""
	}
	return path.Clean(s)
}

func putBestCodeAnchor(best map[string]CodeAnchor, kind, key string, weight float64) {
	k := strings.ToLower(strings.TrimSpace(key))
	if len(k) < 3 || len(k) > 120 || stopSymbolTokens[k] {
		return
	}
	mapKey := kind + "\x00" + k
	if prev, ok := best[mapKey]; !ok || weight > prev.Weight {
		best[mapKey] = CodeAnchor{Kind: kind, Key: k, Weight: weight}
	}
}

func addCodePathAnchors(best map[string]CodeAnchor, raw string, baseWeight float64) {
	clean := normalizeRepoCodePath(raw)
	if clean == "" || clean == "." || strings.HasPrefix(clean, "..") || isSyntheticNotePath(clean) {
		return
	}
	ext := strings.ToLower(path.Ext(clean))
	if ext != "" && !knownCodeExts[ext] {
		return
	}
	lowClean := strings.ToLower(clean)
	if strings.Contains(lowClean, "/") {
		putBestCodeAnchor(best, "file", lowClean, 3.6*baseWeight)
		addParentModuleAnchors(best, path.Dir(lowClean), baseWeight)
	}
	base := path.Base(lowClean)
	stem := strings.TrimSuffix(base, strings.ToLower(path.Ext(base)))
	stem = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(stem, "_test"), ".test"), ".spec")
	if !genericFileStems[stem] && len(stem) >= 3 {
		putBestCodeAnchor(best, "base", base, 2.2*baseWeight)
		putBestCodeAnchor(best, "symbol", stem, 1.6*baseWeight)
	}
}

func addParentModuleAnchors(best map[string]CodeAnchor, dir string, baseWeight float64) {
	if dir == "." || dir == "" {
		return
	}
	if !genericTopDirs[dir] {
		putBestCodeAnchor(best, "dir", dir, 2.5*baseWeight)
	}
	leafMod := path.Base(dir)
	if !genericTopDirs[leafMod] && len(leafMod) >= 3 {
		putBestCodeAnchor(best, "module", leafMod, 1.9*baseWeight)
	}
}

func sortAndCapAnchors(best map[string]CodeAnchor) []CodeAnchor {
	out := make([]CodeAnchor, 0, len(best))
	for _, a := range best {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Weight != out[j].Weight {
			return out[i].Weight > out[j].Weight
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

// ExtractCodeAnchors deterministically extracts file paths, module directories, basenames,
// and code symbols from a note body (with `[!LOCK]` blocks stripped) and any explicit paths.
func ExtractCodeAnchors(relPath, body string, extraPaths ...string) []CodeAnchor {
	safeBody := stripInlineLockedCallouts(body)
	best := make(map[string]CodeAnchor)

	if relPath != "" && !isSyntheticNotePath(relPath) {
		addCodePathAnchors(best, relPath, 1.0)
	}
	for _, ep := range extraPaths {
		addCodePathAnchors(best, ep, 1.0)
	}
	for _, m := range reCodeFilePath.FindAllStringSubmatch(safeBody, -1) {
		addCodePathAnchors(best, m[1], 1.0)
	}
	for _, m := range reBareFileExt.FindAllStringSubmatch(safeBody, -1) {
		addCodePathAnchors(best, m[1], 0.9)
	}
	extractBodySymbolAnchors(best, safeBody)
	return sortAndCapAnchors(best)
}

func extractBodySymbolAnchors(best map[string]CodeAnchor, safeBody string) {
	for _, m := range reBacktickSym.FindAllStringSubmatch(safeBody, -1) {
		tok := strings.TrimSpace(m[1])
		if strings.Contains(tok, "/") && path.Ext(tok) != "" {
			addCodePathAnchors(best, tok, 1.0)
		} else {
			putBestCodeAnchor(best, "symbol", tok, 2.7)
		}
	}
	for _, m := range reDottedSym.FindAllStringSubmatch(safeBody, -1) {
		if !knownCodeExts[strings.ToLower(path.Ext(m[1]))] {
			putBestCodeAnchor(best, "symbol", m[1], 3.0)
		}
	}
	for _, m := range reSnakeSym.FindAllStringSubmatch(safeBody, -1) {
		putBestCodeAnchor(best, "symbol", m[1], 2.8)
	}
	for _, m := range reWordIdent.FindAllStringSubmatch(safeBody, -1) {
		if isCamelOrPascalMultiHump(m[1]) {
			putBestCodeAnchor(best, "symbol", m[1], 3.1)
		}
	}
}

func indexCodeAnchorsTx(ctx context.Context, tx *sql.Tx, shard string, seq int64, relPath, body string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM memory_code_anchors WHERE shard = ? AND seq = ?`, shard, seq); err != nil {
		return err
	}
	repoRoot := lookupSpaceRepoRootTx(ctx, tx, shard)
	anchors := ExtractCodeAnchors(relPath, body)
	if repoRoot == "" {
		repoRoot = autoDiscoverAndBindRepoRootTx(ctx, tx, shard, anchors)
	}
	recUnix := nowUnixForAnchors(repoRoot)
	for _, a := range anchors {
		fileSHA := ""
		if a.Kind == "file" && repoRoot != "" {
			fileSHA = computeRepoFileSHA256(repoRoot, a.Key)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO memory_code_anchors(shard, seq, anchor_kind, anchor_key, weight, file_sha256, recorded_unix)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			shard, seq, a.Kind, a.Key, a.Weight, fileSHA, recUnix,
		); err != nil {
			return err
		}
	}
	return nil
}

type gitWorkspaceCacheEntry struct {
	expires time.Time
	files   []string
}

var gitWorkspaceCache sync.Map // repoRoot -> gitWorkspaceCacheEntry

func findGitRepoRoot(startDir string) string {
	cur := strings.TrimSpace(startDir)
	if cur == "" {
		return ""
	}
	cur, err := filepath.Abs(cur)
	if err != nil {
		return ""
	}
	for range 12 {
		if _, sErr := os.Stat(filepath.Join(cur, ".git")); sErr == nil {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return ""
}

// InspectGitWorkspaceAnchors inspects dirty/staged workspace files (and recent commit co-change paths)
// under cwd within a strict 40 ms budget, caching results for 3s so IDE pre-hooks remain near-instant.
func InspectGitWorkspaceAnchors(cwd string) []string {
	root := findGitRepoRoot(cwd)
	if root == "" {
		return nil
	}
	now := time.Now()
	if cached, ok := gitWorkspaceCache.Load(root); ok {
		ent := cached.(gitWorkspaceCacheEntry)
		if now.Before(ent.expires) {
			return ent.files
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()

	cmd := exec.CommandContext(ctx, "git", "-C", root, "status", "--porcelain", "-uno")
	out, err := cmd.Output()
	var files []string
	seen := make(map[string]bool)
	addFile := func(raw string) {
		clean := normalizeRepoCodePath(raw)
		if clean == "" || seen[clean] || isSyntheticNotePath(clean) {
			return
		}
		seen[clean] = true
		files = append(files, clean)
	}
	if err == nil {
		for line := range bytes.SplitSeq(out, []byte("\n")) {
			if len(line) < 4 {
				continue
			}
			rel := strings.TrimSpace(string(line[3:]))
			if _, after, hasArrow := strings.Cut(rel, " -> "); hasArrow {
				rel = after
			}
			addFile(rel)
			if len(files) >= 16 {
				break
			}
		}
	}
	// If cwd is a subdirectory inside the git repo, include that relative module path as well!
	if absCWD, aErr := filepath.Abs(cwd); aErr == nil {
		if relDir, rErr := filepath.Rel(root, absCWD); rErr == nil {
			relSlash := filepath.ToSlash(relDir)
			if relSlash != "." && !strings.HasPrefix(relSlash, "..") && !genericTopDirs[strings.ToLower(relSlash)] {
				addFile(relSlash + "/_cwd.go")
			}
		}
	}

	gitWorkspaceCache.Store(root, gitWorkspaceCacheEntry{
		expires: now.Add(3 * time.Second),
		files:   files,
	})
	return files
}

func buildQueryAnchorWeights(query string, workspaceFiles []string) (map[string]float64, []string) {
	qAnchors := ExtractCodeAnchors("", query)
	wsAnchors := ExtractCodeAnchors("", "", workspaceFiles...)
	if len(qAnchors) == 0 && len(wsAnchors) == 0 {
		return nil, nil
	}
	keyWeights := make(map[string]float64, len(qAnchors)+len(wsAnchors))
	for _, a := range qAnchors {
		if a.Weight > keyWeights[a.Key] {
			keyWeights[a.Key] = a.Weight
		}
	}
	for _, a := range wsAnchors {
		w := a.Weight * 0.75
		if w > keyWeights[a.Key] {
			keyWeights[a.Key] = w
		}
	}
	keys := make([]string, 0, len(keyWeights))
	for k := range keyWeights {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > 32 {
		keys = keys[:32]
	}
	return keyWeights, keys
}

// SearchByCodeAnchors ranks notes whose indexed code paths, modules, or symbols overlap with
// the query's explicit code references or the developer's active workspace files.
func (idx *Index) SearchByCodeAnchors(ctx context.Context, shard, query string, workspaceFiles []string, limit int) ([]SearchHit, error) {
	if idx == nil || idx.db == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 20
	}
	keyWeights, keys := buildQueryAnchorWeights(query, workspaceFiles)
	if len(keys) == 0 {
		return nil, nil
	}

	const maxAnchorSlots = 32
	args := make([]any, maxAnchorSlots)
	for i := range maxAnchorSlots {
		if i < len(keys) {
			args[i] = keys[i]
		} else {
			args[i] = keys[0]
		}
	}

	rdb, unlock := idx.db.ReadConn()
	defer unlock()

	const (
		anchorQueryAll = `SELECT a.shard, a.seq, COALESCE(m.path, ''), a.anchor_key, a.weight
		                  FROM memory_code_anchors a
		                  LEFT JOIN memory_node_meta m ON m.shard = a.shard AND m.seq = a.seq
		                  WHERE a.anchor_key IN (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
		anchorQueryShard = anchorQueryAll + ` AND a.shard = ?`
	)

	var (
		rows *sql.Rows
		err  error
	)
	if sp := strings.TrimSpace(shard); sp != "" {
		rows, err = rdb.QueryContext(ctx, anchorQueryShard, append(args, sp)...)
	} else {
		rows, err = rdb.QueryContext(ctx, anchorQueryAll, args...)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	type aggHit struct {
		shard   string
		seq     int64
		path    string
		score   float64
		topKey  string
		topKeyW float64
	}
	byDoc := make(map[string]*aggHit)
	for rows.Next() {
		var sh, p, aKey string
		var seq int64
		var docW float64
		if rows.Scan(&sh, &seq, &p, &aKey, &docW) != nil {
			continue
		}
		docID := sh + "\x00" + strconv.FormatInt(seq, 10)
		h, ok := byDoc[docID]
		if !ok {
			h = &aggHit{shard: sh, seq: seq, path: p}
			byDoc[docID] = h
		}
		contrib := keyWeights[aKey] * docW
		h.score += contrib
		if contrib > h.topKeyW {
			h.topKeyW, h.topKey = contrib, aKey
		}
	}
	if err := rows.Err(); err != nil || len(byDoc) == 0 {
		return nil, err
	}

	hits := make([]SearchHit, 0, len(byDoc))
	for _, h := range byDoc {
		hits = append(hits, SearchHit{Shard: h.shard, Seq: h.seq, Path: h.path, Rank: -h.score, Detail: h.topKey})
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Rank != hits[j].Rank {
			return hits[i].Rank < hits[j].Rank
		}
		return hits[i].Seq > hits[j].Seq
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	return hits, nil
}

func autoDiscoverAndBindRepoRootTx(ctx context.Context, tx *sql.Tx, shard string, anchors []CodeAnchor) string {
	var candDirs []string
	if envRoot := strings.TrimSpace(os.Getenv("NEKTAR_WORKSPACE_ROOT")); envRoot != "" {
		candDirs = append(candDirs, envRoot)
	}
	if wd, err := os.Getwd(); err == nil && strings.TrimSpace(wd) != "" {
		candDirs = append(candDirs, wd)
	}
	for _, dir := range candDirs {
		candRoot := resolveCanonicalRepoRoot(dir)
		if candRoot == "" || !anchorsMatchRepoRoot(candRoot, anchors) {
			continue
		}
		if bound := bindSpaceRepoRootTx(ctx, tx, shard, candRoot); bound != "" {
			return bound
		}
	}
	return ""
}

func anchorsMatchRepoRoot(candRoot string, anchors []CodeAnchor) bool {
	for _, a := range anchors {
		if a.Kind != "file" {
			continue
		}
		if _, st, ok := safeResolveRepoFile(candRoot, a.Key); ok && st != nil {
			return true
		}
	}
	return false
}

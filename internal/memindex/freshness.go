package memindex

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	spaceRootMetaPrefix = "space_root:"
	maxFreshnessFileLen = 2 << 20 // 2 MiB safety bound so Recall stays < 2 ms
)

// FreshnessStatus classifies whether a recalled memory still matches the live working tree.
type FreshnessStatus string

const (
	FreshnessTimeless       FreshnessStatus = "timeless"
	FreshnessFresh          FreshnessStatus = "fresh"
	FreshnessDrifted        FreshnessStatus = "drifted"
	FreshnessStale          FreshnessStatus = "stale"
	FreshnessUnverified     FreshnessStatus = "unverified_claim"
	FreshnessUnverifiedAged FreshnessStatus = "unverified_aged"
)

// NoteFreshness summarizes deterministic 3-stage Contextual Drift verification for one fragment.
type NoteFreshness struct {
	Status         FreshnessStatus `json:"status"`
	FreshnessBasis string          `json:"freshnessBasis,omitempty"` // exact_file_hash | symbol_match_file_changed | file_missing | drifted
	CheckedFiles   int             `json:"checkedFiles"`
	DriftedFiles   []string        `json:"driftedFiles,omitempty"`
	MissingFiles   []string        `json:"missingFiles,omitempty"`
	MissingSymbols []string        `json:"missingSymbols,omitempty"`
}

func resolveCanonicalRepoRoot(cwd string) string {
	trimmed := strings.TrimSpace(cwd)
	if trimmed == "" {
		return ""
	}
	if gitRoot := findGitRepoRoot(trimmed); gitRoot != "" {
		return filepath.Clean(gitRoot)
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return ""
	}
	st, err := os.Stat(abs)
	if err != nil || !st.IsDir() {
		return ""
	}
	return filepath.Clean(abs)
}

func spaceRootMetaKey(space string) string {
	return spaceRootMetaPrefix + strings.ToLower(strings.TrimSpace(space))
}

func bindSpaceRepoRootTx(ctx context.Context, tx *sql.Tx, space, cwd string) string {
	sp := strings.TrimSpace(space)
	if sp == "" {
		return ""
	}
	root := resolveCanonicalRepoRoot(cwd)
	if root == "" {
		return ""
	}
	_, _ = tx.ExecContext(ctx,
		`INSERT OR REPLACE INTO memindex_meta(key, value) VALUES (?, ?)`,
		spaceRootMetaKey(sp), root,
	)
	return root
}

func lookupSpaceRepoRootTx(ctx context.Context, tx *sql.Tx, space string) string {
	sp := strings.TrimSpace(space)
	if sp == "" {
		return ""
	}
	var root string
	_ = tx.QueryRowContext(ctx, `SELECT value FROM memindex_meta WHERE key = ?`, spaceRootMetaKey(sp)).Scan(&root)
	return strings.TrimSpace(root)
}

// BindSpaceRepoRoot persists the canonical workspace/Git root directory for a project Space.
func (idx *Index) BindSpaceRepoRoot(ctx context.Context, space, cwd string) string {
	if idx == nil || idx.db == nil {
		return ""
	}
	sp := strings.TrimSpace(space)
	if sp == "" {
		return ""
	}
	root := resolveCanonicalRepoRoot(cwd)
	if root == "" {
		return ""
	}
	_ = idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO memindex_meta(key, value) VALUES (?, ?)`,
			spaceRootMetaKey(sp), root,
		)
		return err
	})
	return root
}

// GetSpaceRepoRoot returns the bound workspace/Git root directory for space (if known).
func (idx *Index) GetSpaceRepoRoot(ctx context.Context, space string) string {
	if idx == nil || idx.db == nil || strings.TrimSpace(space) == "" {
		return ""
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()
	var root string
	_ = rdb.QueryRowContext(ctx, `SELECT value FROM memindex_meta WHERE key = ?`, spaceRootMetaKey(space)).Scan(&root)
	return strings.TrimSpace(root)
}

func safeResolveRepoFile(repoRoot, relKey string) (string, os.FileInfo, bool) {
	if repoRoot == "" || relKey == "" {
		return "", nil, false
	}
	cleanRel := path.Clean(strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(relKey)), "/"))
	if cleanRel == "." || cleanRel == "" || strings.HasPrefix(cleanRel, "..") {
		return "", nil, false
	}
	full := filepath.Join(repoRoot, filepath.FromSlash(cleanRel))
	relCheck, err := filepath.Rel(repoRoot, full)
	if err != nil || strings.HasPrefix(filepath.ToSlash(relCheck), "..") {
		return "", nil, false
	}
	st, err := os.Lstat(full)
	if err != nil {
		if os.IsNotExist(err) {
			return full, nil, true
		}
		return "", nil, false
	}
	if !st.Mode().IsRegular() {
		return "", nil, false
	}
	return full, st, true
}

func computeNormalizedBytesSHA256(raw []byte) string {
	norm := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	sum := sha256.Sum256(norm)
	return hex.EncodeToString(sum[:])
}

func computeRepoFileSHA256(repoRoot, relKey string) string {
	full, st, ok := safeResolveRepoFile(repoRoot, relKey)
	if !ok || st == nil || st.Size() > maxFreshnessFileLen {
		return ""
	}
	raw, err := os.ReadFile(full)
	if err != nil {
		return ""
	}
	return computeNormalizedBytesSHA256(raw)
}

type storedAnchorRow struct {
	kind         string
	key          string
	weight       float64
	fileSHA256   string
	recordedUnix int64
}

func (idx *Index) loadStoredNoteAnchors(ctx context.Context, shard string, seq int64) ([]storedAnchorRow, []string) {
	rdb, unlock := idx.db.ReadConn()
	defer unlock()

	rows, err := rdb.QueryContext(ctx,
		`SELECT anchor_kind, anchor_key, weight, file_sha256, recorded_unix
		 FROM memory_code_anchors WHERE shard = ? AND seq = ?`,
		strings.TrimSpace(shard), seq,
	)
	if err != nil {
		return nil, nil
	}
	defer func() { _ = rows.Close() }()

	var fileAnchors, symbolAnchors []storedAnchorRow
	fileStemSet := make(map[string]bool)
	for rows.Next() {
		var r storedAnchorRow
		if rows.Scan(&r.kind, &r.key, &r.weight, &r.fileSHA256, &r.recordedUnix) != nil {
			continue
		}
		switch r.kind {
		case "file":
			fileAnchors = append(fileAnchors, r)
			stem := trimTestFileStem(path.Base(r.key))
			if stem != "" {
				fileStemSet[stem] = true
			}
		case "symbol":
			symbolAnchors = append(symbolAnchors, r)
		}
	}
	if rows.Err() != nil {
		return nil, nil
	}
	return fileAnchors, selectCheckSymbols(symbolAnchors, fileStemSet)
}

func trimTestFileStem(base string) string {
	stem := strings.TrimSuffix(base, path.Ext(base))
	stem = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(stem, "_test"), ".test"), ".spec")
	return stem
}

func selectCheckSymbols(symbolAnchors []storedAnchorRow, fileStemSet map[string]bool) []string {
	sort.Slice(symbolAnchors, func(i, j int) bool {
		return symbolAnchors[i].weight > symbolAnchors[j].weight
	})
	var out []string
	for _, sa := range symbolAnchors {
		if len(sa.key) < 4 || fileStemSet[sa.key] {
			continue
		}
		out = append(out, sa.key)
		if len(out) >= 10 {
			break
		}
	}
	return out
}

type repoFileScanResult struct {
	checkedFiles  int
	existingFiles int
	modifiedFiles []string
	missingFiles  []string
	lowerCorpus   []byte
}

func scanRepoFileAnchors(repoRoot string, fileAnchors []storedAnchorRow, createdAtUnix int64) repoFileScanResult {
	var res repoFileScanResult
	var buf bytes.Buffer
	for _, fa := range fileAnchors {
		if fa.recordedUnix > 0 && fa.fileSHA256 == "" {
			continue // Hypothetical example path that never existed when recorded
		}
		full, st, ok := safeResolveRepoFile(repoRoot, fa.key)
		if !ok {
			continue
		}
		if st == nil {
			if fa.fileSHA256 != "" || dirExistsUnderRepo(repoRoot, path.Dir(fa.key)) {
				res.checkedFiles++
				res.missingFiles = append(res.missingFiles, fa.key)
			}
			continue
		}
		res.checkedFiles++
		res.existingFiles++
		if st.Size() > maxFreshnessFileLen {
			if fa.fileSHA256 != "" {
				res.modifiedFiles = append(res.modifiedFiles, fa.key)
			}
			continue
		}
		raw, rErr := os.ReadFile(full)
		if rErr != nil {
			continue
		}
		buf.Write(bytes.ToLower(raw))
		buf.WriteByte('\n')
		if !isAnchoredFileUnchanged(raw, st, fa.fileSHA256, createdAtUnix) {
			res.modifiedFiles = append(res.modifiedFiles, fa.key)
		}
	}
	sort.Strings(res.modifiedFiles)
	sort.Strings(res.missingFiles)
	res.lowerCorpus = buf.Bytes()
	return res
}

func isAnchoredFileUnchanged(raw []byte, st os.FileInfo, recordedSHA string, createdAtUnix int64) bool {
	if recordedSHA != "" {
		return strings.EqualFold(computeNormalizedBytesSHA256(raw), recordedSHA)
	}
	return createdAtUnix > 0 && st.ModTime().Unix() <= createdAtUnix
}

func containsSymbolWord(lowerCorpus []byte, lowerSym string) bool {
	if lowerSym == "" {
		return false
	}
	needle := []byte(lowerSym)
	isWord := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
	}
	off := 0
	for {
		idx := bytes.Index(lowerCorpus[off:], needle)
		if idx < 0 {
			return false
		}
		pos := off + idx
		end := pos + len(needle)
		leftOK := pos == 0 || !isWord(lowerCorpus[pos-1])
		rightOK := end >= len(lowerCorpus) || !isWord(lowerCorpus[end])
		if leftOK && rightOK {
			return true
		}
		off = pos + 1
	}
}

func findMissingSymbols(lowerCorpus []byte, checkSymbols []string) []string {
	var missing []string
	for _, sym := range checkSymbols {
		if !containsSymbolWord(lowerCorpus, sym) {
			missing = append(missing, sym)
		}
	}
	sort.Strings(missing)
	return missing
}

// EvaluateNoteFreshness runs Nektar's 3-stage anti-false-positive Contextual Drift check in <2 ms.
func (idx *Index) EvaluateNoteFreshness(ctx context.Context, shard string, seq int64, createdAtUnix int64, cwdOverride string) NoteFreshness {
	if idx == nil || idx.db == nil || seq <= 0 || strings.TrimSpace(shard) == "" {
		return NoteFreshness{Status: FreshnessTimeless}
	}
	repoRoot := resolveCanonicalRepoRoot(cwdOverride)
	if repoRoot == "" {
		repoRoot = idx.GetSpaceRepoRoot(ctx, shard)
	}
	if repoRoot == "" {
		return idx.evaluateAnchorlessEpistemicFreshness(ctx, shard, seq, createdAtUnix)
	}

	fileAnchors, checkSymbols := idx.loadStoredNoteAnchors(ctx, shard, seq)
	if len(fileAnchors) == 0 {
		return idx.evaluateAnchorlessEpistemicFreshness(ctx, shard, seq, createdAtUnix)
	}

	scan := scanRepoFileAnchors(repoRoot, fileAnchors, createdAtUnix)
	if scan.checkedFiles == 0 {
		return idx.evaluateAnchorlessEpistemicFreshness(ctx, shard, seq, createdAtUnix)
	}
	if scan.existingFiles == 0 && len(scan.missingFiles) > 0 {
		return NoteFreshness{Status: FreshnessStale, FreshnessBasis: "file_missing", CheckedFiles: scan.checkedFiles, MissingFiles: scan.missingFiles}
	}
	if len(scan.modifiedFiles) == 0 && len(scan.missingFiles) == 0 {
		return NoteFreshness{Status: FreshnessFresh, FreshnessBasis: "exact_file_hash", CheckedFiles: scan.checkedFiles}
	}

	missingSyms := findMissingSymbols(scan.lowerCorpus, checkSymbols)
	if len(scan.missingFiles) == 0 && len(checkSymbols) > 0 && len(missingSyms) == 0 {
		return NoteFreshness{Status: FreshnessFresh, FreshnessBasis: "symbol_match_file_changed", CheckedFiles: scan.checkedFiles, DriftedFiles: scan.modifiedFiles}
	}
	return NoteFreshness{
		Status:         FreshnessDrifted,
		FreshnessBasis: "drifted",
		CheckedFiles:   scan.checkedFiles,
		DriftedFiles:   scan.modifiedFiles,
		MissingFiles:   scan.missingFiles,
		MissingSymbols: missingSyms,
	}
}

func dirExistsUnderRepo(repoRoot, relDir string) bool {
	clean := path.Clean(strings.TrimSpace(relDir))
	if clean == "." || clean == "" || strings.HasPrefix(clean, "..") {
		return false
	}
	st, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(clean)))
	return err == nil && st.IsDir()
}

// FormatDriftWarningBanner returns a compact 1-line warning prefix for drifted memories (or "" when fresh/timeless).
func FormatDriftWarningBanner(f NoteFreshness) string {
	switch f.Status {
	case FreshnessDrifted:
		target := firstNonEmptyAnchorFile(f.DriftedFiles, f.MissingFiles)
		if len(f.MissingSymbols) > 0 && target != "" {
			return "[⚠ CODE-DRIFTED: " + target + " changed (missing " + f.MissingSymbols[0] + ") — check current file] "
		}
		if target != "" {
			return "[⚠ CODE-DRIFTED: " + target + " changed since verified — check current file] "
		}
		return "[⚠ CODE-DRIFTED: cited code changed since verified — check current file] "
	case FreshnessStale:
		if len(f.MissingFiles) > 0 {
			return "[⚠ STALE: " + f.MissingFiles[0] + " deleted from repo] "
		}
		return "[⚠ STALE: cited files deleted from repo] "
	case FreshnessUnverifiedAged:
		return "[⚠ UNVERIFIED AGENT CLAIM (>14d, no file/proof anchor) — verify or confirm before relying] "
	default:
		return ""
	}
}

func firstNonEmptyAnchorFile(a, b []string) string {
	if len(a) > 0 {
		return a[0]
	}
	if len(b) > 0 {
		return b[0]
	}
	return ""
}

func nowUnixForAnchors(repoRoot string) int64 {
	if strings.TrimSpace(repoRoot) == "" {
		return 0
	}
	return time.Now().Unix()
}

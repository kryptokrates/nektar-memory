package materialize

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/natefinch/atomic"

	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	memory "github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
)

const (
	ManifestFileName = ".nektar-materialize.json"
	materializeTruth = "Materialized files are deterministic read-only projections of Nektar Memory fragments. Proofs establish committed & unaltered provenance, not objective external truth."
)

var (
	// ErrUnsealForbidden blocks unsealing Level-80 secrets over MCP or non-operator principals.
	ErrUnsealForbidden = errors.New("materialize: --unseal is restricted to local owner CLI (Level 100) and is strictly forbidden over MCP")
)

// DriftConflict reports a target file on disk that was manually modified after materialization.
type DriftConflict struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
	Hint   string `json:"hint"`
}

// Request configures universal fragment-to-file reconstruction and format compilation.
type Request struct {
	Space           string
	Branch          string
	OutPath         string // target directory or single file path
	FilterPath      string // optional single logical document path inside Space
	Format          string // auto | md | obsidian | txt | llms-txt
	AtRef           string // optional commit hash prefix or tag name for historical reconstruction
	Unseal          bool
	AllowUnseal     bool // true ONLY on local owner CLI; ALWAYS false on MCP / remote calls
	Force           bool
	ReadOnlyChmod   bool
	Principal       policy.Principal
	ActiveRulesMD   []byte
	FreshnessLookup func(ctx context.Context, space string, seq int64) (status, note string)
}

// Result summarizes a completed materialization pass.
type Result struct {
	OK                    bool            `json:"ok"`
	Space                 string          `json:"space"`
	Branch                string          `json:"branch"`
	ResolvedCommit        string          `json:"resolvedCommit,omitempty"`
	Format                string          `json:"format"`
	OutPath               string          `json:"outPath"`
	MaterializedFiles     []string        `json:"materializedFiles,omitempty"`
	UnchangedFiles        []string        `json:"unchangedFiles,omitempty"`
	SkippedModifiedOnDisk []DriftConflict `json:"skippedModifiedOnDisk,omitempty"`
	RedactedLocks         int             `json:"redactedLocks"`
	UnsealedLocks         int             `json:"unsealedLocks"`
	TruthNote             string          `json:"truthNote"`
}

type diskManifest struct {
	Schema string            `json:"schema"`
	Space  string            `json:"space"`
	Files  map[string]string `json:"files"` // relPath -> rendered SHA-256
}

type activeSnapshot struct {
	maxSeq         int64
	resolvedCommit string
	byPath         map[string]store.FragmentRecord
	bySeq          map[int64]store.FragmentRecord
	byEH16         map[string]store.FragmentRecord
	refinedLocks   map[int64][]store.FragmentRecord
	activeOrdered  []store.FragmentRecord
}

type renderedArtifact struct {
	relPath  string
	content  []byte
	isBinary bool
}

// Materialize deterministically compiles active (or historical `--at`) fragments into read-only files on disk.
func Materialize(ctx context.Context, mem *memory.Service, req Request) (*Result, error) {
	if mem == nil || mem.DB() == nil {
		return nil, errors.New("materialize: memory service is unavailable")
	}
	if req.Unseal && (!req.AllowUnseal || req.Principal.Level < 100) {
		return nil, ErrUnsealForbidden
	}
	space := strings.TrimSpace(req.Space)
	if space == "" {
		return nil, errors.New("materialize: space name is required")
	}
	branch := strings.TrimSpace(req.Branch)
	if branch == "" {
		branch = "main"
	}
	outRaw := strings.TrimSpace(req.OutPath)
	if outRaw == "" {
		return nil, errors.New("materialize: target output path is required")
	}
	absOut, err := filepath.Abs(outRaw)
	if err != nil {
		return nil, fmt.Errorf("materialize: resolve output path: %w", err)
	}
	format := normalizeFormat(req.Format)

	snap, err := loadSnapshotAt(ctx, mem, space, branch, req.AtRef)
	if err != nil {
		return nil, err
	}

	res := &Result{
		OK:             true,
		Space:          space,
		Branch:         branch,
		ResolvedCommit: snap.resolvedCommit,
		Format:         format,
		OutPath:        absOut,
		TruthNote:      materializeTruth,
	}

	artifacts, err := compileArtifacts(ctx, mem, snap, req, format, res)
	if err != nil {
		return nil, err
	}

	if err := writeArtifactsWithDriftGuard(absOut, req, artifacts, res); err != nil {
		return nil, err
	}
	return res, nil
}

func normalizeFormat(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return "auto"
	case "md", "markdown":
		return "md"
	case "obsidian", "vault":
		return "obsidian"
	case "txt", "text", "plain":
		return "txt"
	case "llms-txt", "llmstxt", "llms.txt":
		return "llms-txt"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func resolveMaxSeqAndCommit(ctx context.Context, mem *memory.Service, space, branch, atRef string) (int64, string, error) {
	if ref := strings.TrimSpace(atRef); ref != "" {
		c, err := mem.ResolveCommitRef(ctx, space, ref)
		if err != nil {
			return 0, "", fmt.Errorf("materialize: resolve ref %q in %s: %w", ref, space, err)
		}
		maxSeq := int64(math.MaxInt64)
		if c.Seq > 0 {
			maxSeq = c.Seq
		}
		return maxSeq, c.CommitHash, nil
	}
	resolvedCommit := ""
	if br, bErr := mem.DB().GetMemBranch(space, branch); bErr == nil && br.HeadCommit != "" {
		resolvedCommit = br.HeadCommit
	}
	return math.MaxInt64, resolvedCommit, nil
}

func collectSupersededSeqs(frags []store.FragmentRecord, space string, maxSeq int64) (map[int64]store.FragmentRecord, map[int64]bool) {
	bySeq := make(map[int64]store.FragmentRecord, len(frags))
	superseded := make(map[int64]bool)
	for _, f := range frags {
		if f.Seq > maxSeq || f.Forgotten {
			continue
		}
		bySeq[f.Seq] = f
		prov, pErr := core.ParseProvenance(f.Provenance)
		if pErr != nil {
			continue
		}
		for _, edge := range prov.Refines {
			if edge.Kind == core.RefinementSupersedes && (edge.TargetShard == "" || edge.TargetShard == space) {
				superseded[edge.TargetSeq] = true
			}
		}
	}
	return bySeq, superseded
}

func loadSnapshotAt(ctx context.Context, mem *memory.Service, space, branch, atRef string) (*activeSnapshot, error) {
	maxSeq, resolvedCommit, err := resolveMaxSeqAndCommit(ctx, mem, space, branch, atRef)
	if err != nil {
		return nil, err
	}
	frags, err := mem.DB().ListFragments(space)
	if err != nil {
		return nil, fmt.Errorf("materialize: list fragments for %s: %w", space, err)
	}
	bySeq, superseded := collectSupersededSeqs(frags, space, maxSeq)

	byPath := make(map[string]store.FragmentRecord)
	byEH16 := make(map[string]store.FragmentRecord)
	refinedLocks := make(map[int64][]store.FragmentRecord)
	var active []store.FragmentRecord
	for _, f := range frags {
		if f.Seq > maxSeq || f.Forgotten || superseded[f.Seq] {
			continue
		}
		active = append(active, f)
		if f.Path != "" {
			if prev, exists := byPath[f.Path]; !exists || f.Seq >= prev.Seq {
				byPath[f.Path] = f
			}
		}
		if eh16 := strings.ToLower(shortCiphertextEH(f.Ciphertext)); eh16 != "" {
			byEH16[eh16] = f
		}
		recordRefinedLockParent(f, space, refinedLocks)
	}
	sort.Slice(active, func(i, j int) bool { return active[i].Seq < active[j].Seq })

	return &activeSnapshot{
		maxSeq:         maxSeq,
		resolvedCommit: resolvedCommit,
		byPath:         byPath,
		bySeq:          bySeq,
		byEH16:         byEH16,
		refinedLocks:   refinedLocks,
		activeOrdered:  active,
	}, nil
}

func recordRefinedLockParent(f store.FragmentRecord, space string, refinedLocks map[int64][]store.FragmentRecord) {
	if f.Level < LockVaultLevel {
		return
	}
	prov, err := core.ParseProvenance(f.Provenance)
	if err != nil {
		return
	}
	for _, edge := range prov.Refines {
		if edge.Kind == core.RefinementRefines && (edge.TargetShard == "" || edge.TargetShard == space) && edge.TargetSeq > 0 {
			refinedLocks[edge.TargetSeq] = append(refinedLocks[edge.TargetSeq], f)
		}
	}
}

type lockResolveEnv struct {
	mem          *memory.Service
	snap         *activeSnapshot
	defaultSpace string
	isMD         bool
	unseal       bool
	res          *Result
}

func resolveLockTokensInText(ctx context.Context, env lockResolveEnv, body string) (string, error) {
	var resolveErr error
	out := reLockRefToken.ReplaceAllStringFunc(body, func(tok string) string {
		if resolveErr != nil {
			return tok
		}
		m := reLockRefToken.FindStringSubmatch(tok)
		if len(m) < 5 {
			return tok
		}
		sp, seqStr, eh16, syntax := m[1], m[2], m[3], m[4]
		lockPath := ""
		if len(m) >= 6 {
			lockPath = m[5]
		}
		seq, err := strconv.ParseInt(seqStr, 10, 64)
		if err != nil {
			return tok
		}
		resolvedRec, hasRec := locateLockFragment(env, sp, seq, eh16, lockPath)
		effSeq, effEH := seq, eh16
		if hasRec {
			effSeq = resolvedRec.Seq
			if actualEH := shortCiphertextEH(resolvedRec.Ciphertext); actualEH != "" {
				effEH = actualEH
			}
		}
		if !env.unseal {
			env.res.RedactedLocks++
			return FormatRedactedPlaceholder(env.isMD, sp, effSeq, effEH)
		}
		plain, err := decryptResolvedLock(ctx, env, sp, seq, resolvedRec, hasRec)
		if err != nil {
			resolveErr = err
			return tok
		}
		env.res.UnsealedLocks++
		return FormatUnsealedLock(syntax, plain)
	})
	return out, resolveErr
}

func ehPrefixMatches(ciphertext []byte, lowEH string) bool {
	if lowEH == "" || len(ciphertext) == 0 {
		return true
	}
	full := strings.ToLower(core.ToHex(core.ComputeEH(ciphertext)))
	return strings.HasPrefix(full, lowEH)
}

func locateLockInSnapshot(snap *activeSnapshot, seq int64, lowEH, lockPath string) (store.FragmentRecord, bool) {
	if rec, ok := snap.bySeq[seq]; ok && ehPrefixMatches(rec.Ciphertext, lowEH) {
		return rec, true
	}
	if lowEH != "" {
		if rec, ok := snap.byEH16[lowEH]; ok {
			return rec, true
		}
	}
	if lockPath != "" {
		if rec, ok := snap.byPath[lockPath]; ok && rec.Level >= LockVaultLevel {
			return rec, true
		}
	}
	return store.FragmentRecord{}, false
}

// locateLockFragment resolves a Level-80 lock across (1) exact Seq+EH match, (2) O(1) EH16 ciphertext digest
// lookup (survives Seq renumbering), and (3) O(1) logical lockPath lookup (survives cross-machine re-encryption).
func locateLockFragment(env lockResolveEnv, sp string, seq int64, eh16, lockPath string) (store.FragmentRecord, bool) {
	lowEH := strings.ToLower(strings.TrimSpace(eh16))
	if sp == env.defaultSpace && env.snap != nil {
		if rec, ok := locateLockInSnapshot(env.snap, seq, lowEH, lockPath); ok {
			return rec, true
		}
	}
	if r, gErr := env.mem.DB().GetFragment(sp, seq); gErr == nil && r.Seq > 0 && !r.Forgotten && ehPrefixMatches(r.Ciphertext, lowEH) {
		return r, true
	}
	return store.FragmentRecord{}, false
}

func decryptResolvedLock(
	ctx context.Context,
	env lockResolveEnv,
	sp string,
	origSeq int64,
	rec store.FragmentRecord,
	found bool,
) (string, error) {
	if !found {
		return "", fmt.Errorf("materialize: locked fragment %s#%d not found or forgotten", sp, origSeq)
	}
	plain, ok := env.mem.OpenLocalFragmentPreview(ctx, rec)
	if !ok {
		return "", fmt.Errorf("materialize: failed to decrypt %s#%d", sp, rec.Seq)
	}
	return plain, nil
}

func writeArtifactsWithDriftGuard(absOut string, req Request, artifacts []renderedArtifact, res *Result) error {
	if len(artifacts) == 0 {
		return nil
	}
	singleFileMode := len(artifacts) == 1 && req.FilterPath != "" && !dirExistsOnDisk(absOut) && filepath.Ext(absOut) != ""
	rootDir := absOut
	if singleFileMode {
		rootDir = filepath.Dir(absOut)
		artifacts[0].relPath = filepath.ToSlash(filepath.Base(absOut))
	}
	if err := os.MkdirAll(rootDir, 0o750); err != nil {
		return fmt.Errorf("materialize: mkdir %s: %w", rootDir, err)
	}

	manifestPath := filepath.Join(rootDir, ManifestFileName)
	man := loadDiskManifest(manifestPath, req.Space)

	for _, art := range artifacts {
		cleanRel := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(art.relPath)), "/")
		if cleanRel == "" || strings.Contains(cleanRel, "..") {
			continue
		}
		dst := filepath.Join(rootDir, filepath.FromSlash(cleanRel))
		nextSHA := artifactDigestHex(art.content, art.isBinary)

		if curBytes, rErr := os.ReadFile(dst); rErr == nil { //nolint:gosec // explicit user materialize target directory
			curSHA := artifactDigestHex(curBytes, art.isBinary)
			if curSHA == nextSHA {
				man.Files[cleanRel] = nextSHA
				res.UnchangedFiles = append(res.UnchangedFiles, cleanRel)
				continue
			}
			prevRendered := man.Files[cleanRel]
			if !req.Force && (prevRendered == "" || curSHA != prevRendered) {
				res.SkippedModifiedOnDisk = append(res.SkippedModifiedOnDisk, DriftConflict{
					Path:   cleanRel,
					Reason: "modified_on_disk",
					Hint:   fmt.Sprintf("File differs from last Nektar render; run 'nektar ingest %s' to import into fragments or pass '--force' to overwrite.", cleanRel),
				})
				continue
			}
			_ = os.Chmod(dst, 0o600) //nolint:gosec // allow atomic replacement of previously read-only generated file
		}

		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return err
		}
		if err := atomic.WriteFile(dst, bytes.NewReader(art.content)); err != nil {
			return fmt.Errorf("materialize: write %s: %w", cleanRel, err)
		}
		if req.ReadOnlyChmod {
			_ = os.Chmod(dst, 0o400)
		}
		man.Files[cleanRel] = nextSHA
		res.MaterializedFiles = append(res.MaterializedFiles, cleanRel)
	}

	saveDiskManifest(manifestPath, man)
	return nil
}

func dirExistsOnDisk(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func artifactDigestHex(b []byte, isBinary bool) string {
	data := b
	if !isBinary {
		data = NormalizeLF(b)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ReadManifestSpace reads `<outPath>/.nektar-materialize.json` (when present) and returns its
// recorded Space name so re-materializing an Obsidian/Markdown folder without `-space` targets
// the right Space regardless of the caller's current working directory.
func ReadManifestSpace(outPath string) string {
	clean := strings.TrimSpace(outPath)
	if clean == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(clean, ManifestFileName)) //nolint:gosec // explicit materialize target directory
	if err != nil {
		return ""
	}
	var m diskManifest
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	return strings.TrimSpace(m.Space)
}

func loadDiskManifest(p, space string) diskManifest {
	m := diskManifest{Schema: "nektar-materialize-manifest/v1", Space: space, Files: make(map[string]string)}
	if raw, err := os.ReadFile(p); err == nil { //nolint:gosec // local materialize manifest in output root
		_ = json.Unmarshal(raw, &m)
	}
	if m.Files == nil {
		m.Files = make(map[string]string)
	}
	m.Space = space
	return m
}

func saveDiskManifest(p string, m diskManifest) {
	if raw, err := json.MarshalIndent(m, "", "  "); err == nil {
		_ = atomic.WriteFile(p, bytes.NewReader(append(raw, '\n')))
	}
}

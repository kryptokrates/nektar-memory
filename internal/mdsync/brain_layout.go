package mdsync

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-memory/internal/ilang"
)

// Canonical Mem-Forever compatible brain file paths (relative POSIX paths inside a Space/repo).
const (
	BrainEntryPath   = "BRAIN.md"
	BrainHandoffPath = "handoff/CURRENT.md"
	BrainSoulPath    = "soul/soul.md"
	BrainAgentPath   = "soul/agent.md"
	BrainIndexPath   = "memory/MEMORY.md"
)

// BrainInitOptions configures scaffolding a Mem-Forever compatible brain directory.
type BrainInitOptions struct {
	OwnerName string
	AgentName string
	Project   string
	Date      string
}

// BrainInitReport summarizes files created vs preserved during InitBrainDir.
type BrainInitReport struct {
	RootDir   string   `json:"rootDir"`
	Created   []string `json:"created,omitempty"`
	Preserved []string `json:"preserved,omitempty"`
}

// IsBrainDir reports whether rootDir follows the Mem-Forever brain layout (BRAIN.md + handoff/CURRENT.md).
func IsBrainDir(rootDir string) bool {
	if strings.TrimSpace(rootDir) == "" {
		return false
	}
	_, err1 := os.Stat(filepath.Join(rootDir, BrainEntryPath))
	_, err2 := os.Stat(filepath.Join(rootDir, filepath.FromSlash(BrainHandoffPath)))
	return err1 == nil && err2 == nil
}

// InitBrainDir creates a Mem-Forever compatible folder layout without overwriting existing user files.
// Secrets placed in `> [!LOCK]` blocks are automatically encrypted in the Locked Vault when synced by mdsync.
func InitBrainDir(rootDir string, opts BrainInitOptions) (*BrainInitReport, error) {
	absRoot, err := filepath.Abs(strings.TrimSpace(rootDir))
	if err != nil {
		return nil, fmt.Errorf("mdsync: resolve brain root: %w", err)
	}
	if err := os.MkdirAll(absRoot, 0o700); err != nil {
		return nil, fmt.Errorf("mdsync: mkdir brain root: %w", err)
	}
	for _, sub := range []string{"handoff", "soul", "memory", "log", "vault"} {
		if err := os.MkdirAll(filepath.Join(absRoot, sub), 0o700); err != nil {
			return nil, err
		}
	}
	owner := strings.TrimSpace(opts.OwnerName)
	if owner == "" {
		owner = "Owner"
	}
	agent := strings.TrimSpace(opts.AgentName)
	if agent == "" {
		agent = "Agent"
	}
	proj := strings.TrimSpace(opts.Project)
	if proj == "" {
		proj = filepath.Base(absRoot)
	}
	today := strings.TrimSpace(opts.Date)
	if today == "" {
		today = time.Now().Format("2006-01-02")
	}

	initProg := ilang.FormatProgressBlock(ilang.ProgressEntry{
		Date:       today,
		Done:       "Initialized encrypted Nektar + iLang brain",
		Next:       "Record preferences in soul/ and active tasks in handoff/CURRENT.md",
		Unverified: "none",
	})

	templates := map[string]string{
		BrainEntryPath: fmt.Sprintf(`::ILANG::v5.0
[TYPE:brain][ID:%s][DATE:%s][LANG:en]
::MEMORY{layout:mem-forever-compatible|encryption:clka-v3-l80|proof:nektar-bsv}
::RULE{read_first:BRAIN.md,handoff/CURRENT.md,soul/soul.md,memory/MEMORY.md|local_first:local_clone_and_store_are_authoritative_report_remote_deltas_as_sync_gap|no_second_copy:never_store_code_paths_or_live_state_HEAD_holds|secrets:wrap_in_LOCK_callout_never_plaintext}

# %s Brain

- **Handoff:** [handoff/CURRENT.md](handoff/CURRENT.md)
- **Owner Profile:** [soul/soul.md](soul/soul.md)
- **Agent Persona:** [soul/agent.md](soul/agent.md)
- **Memory Index:** [memory/MEMORY.md](memory/MEMORY.md)
- **Local-First (v3.4):** Memory on this machine is authoritative; read remotes second only to cross-check and report remote-only deltas as a sync gap, never overwriting local state.
- **Zero Second-Copy Drift:** Never store file paths, function behavior, or live server state that `+"`HEAD`"+` holds; keep only irreducible reasoning (`+"`why`"+` chosen/rejected, boundaries), doors, and active handoff.
- **Vault Note:** Wrap any private secret in a `+"`> [!LOCK]`"+` callout so Nektar encrypts it in your Locked Vault before Git sync.
`, proj, today, proj),
		BrainHandoffPath: fmt.Sprintf("# Current Handoff\n\n%s\n\n## Active Context\n\n- Project: %s\n- Status: Ready for multi-agent handoff with verifiable receipts.\n", initProg, proj),
		BrainSoulPath:    fmt.Sprintf("# Owner Soul\n\n- Owner: %s\n- Principle: Human sets direction; AI executes within deterministic Nektar rules.\n", owner),
		BrainAgentPath:   fmt.Sprintf("# Agent Working Contract\n\n- Agent: %s\n- Protocol: Offline MIT iLang v5.0 + Nektar Shared Brain & Immune System.\n", agent),
		BrainIndexPath:   "# Memory Index\n\nOne file per durable topic under `memory/`. Keep this index compact (~1 line per memory).\n",
		".gitignore":     "__pycache__/\n*.pyc\n*.tmp\n.nektar-local/\nenv/otp.json\n",
		"log/.gitkeep":   "",
		"vault/.gitkeep": "",
	}

	rep := &BrainInitReport{RootDir: absRoot}
	for rel, content := range templates {
		dst := filepath.Join(absRoot, filepath.FromSlash(rel))
		if _, statErr := os.Stat(dst); statErr == nil {
			rep.Preserved = append(rep.Preserved, rel)
			continue
		}
		if err := os.WriteFile(dst, []byte(content), 0o600); err != nil {
			return nil, fmt.Errorf("mdsync: write %s: %w", rel, err)
		}
		rep.Created = append(rep.Created, rel)
	}
	return rep, nil
}

// BrainCheckReport reports offline integrity & validation checks on a Mem-Forever compatible brain folder.
type BrainCheckReport struct {
	OK             bool                    `json:"ok"`
	RootDir        string                  `json:"rootDir"`
	Strict         bool                    `json:"strict,omitempty"`
	MissingFiles   []string                `json:"missingFiles,omitempty"`
	Progress       *ilang.ProgressEntry    `json:"progress,omitempty"`
	BrainValidate  *ilang.ValidationResult `json:"brainValidate,omitempty"`
	HandoffErrors  []string                `json:"handoffErrors,omitempty"`
	PlaintextLocks []string                `json:"plaintextLocks,omitempty"`
	Hygiene        *ilang.HygieneReport    `json:"hygiene,omitempty"`
	SyncGap        *SyncGapReport          `json:"syncGap,omitempty"`
}

// CheckBrainDir validates layout, iLang syntax, ::PROGRESS integrity, hygiene (30d/90d decay + orphan constants),
// and flags unsiphoned [!LOCK] blocks.
func CheckBrainDir(rootDir string) (*BrainCheckReport, error) {
	return CheckBrainDirExt(rootDir, false, nil)
}

// CheckBrainDirExt runs CheckBrainDir with optional strict hygiene enforcement (`strict=true` fails on broken
// constant edges, expired non-owner blocks, or stale_after files) and known door identifiers.
func CheckBrainDirExt(rootDir string, strict bool, knownDoors map[string]bool) (*BrainCheckReport, error) {
	absRoot, err := filepath.Abs(strings.TrimSpace(rootDir))
	if err != nil {
		return nil, err
	}
	rep := &BrainCheckReport{OK: true, RootDir: absRoot, Strict: strict}
	for _, req := range []string{BrainEntryPath, BrainHandoffPath, BrainSoulPath, BrainIndexPath} {
		if _, err := os.Stat(filepath.Join(absRoot, filepath.FromSlash(req))); err != nil {
			rep.MissingFiles = append(rep.MissingFiles, req)
			rep.OK = false
		}
	}
	if raw, err := os.ReadFile(filepath.Join(absRoot, BrainEntryPath)); err == nil {
		vr, vErr := ilang.Validate(string(raw), strict)
		if vErr != nil {
			return nil, vErr
		}
		rep.BrainValidate = vr
		if !vr.OK {
			rep.OK = false
		}
	}
	if raw, err := os.ReadFile(filepath.Join(absRoot, filepath.FromSlash(BrainHandoffPath))); err == nil {
		p := ilang.LatestProgress(string(raw))
		rep.Progress = p
		if p == nil {
			rep.HandoffErrors = append(rep.HandoffErrors, "handoff/CURRENT.md missing ::PROGRESS{...} block")
			rep.OK = false
		} else if err := ilang.ValidateProgress(*p); err != nil {
			rep.HandoffErrors = append(rep.HandoffErrors, err.Error())
			rep.OK = false
		}
	}
	// Collect Markdown files for unsiphoned [!LOCK] scan and deterministic 30d/90d decay & orphan hygiene scan.
	mdFiles := make(map[string]string)
	_ = filepath.WalkDir(absRoot, func(path string, d os.DirEntry, wErr error) error {
		if wErr != nil {
			return nil //nolint:nilerr // skip unreadable/vanished entries during best-effort layout scan
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(strings.ToLower(d.Name()), ".md") {
			return nil
		}
		if b, rErr := os.ReadFile(path); rErr == nil {
			txt := string(b)
			rel, rErr2 := filepath.Rel(absRoot, path)
			if rErr2 == nil {
				relSlash := filepath.ToSlash(rel)
				mdFiles[relSlash] = txt
				if hasPlaintextLockCallout(txt) {
					rep.PlaintextLocks = append(rep.PlaintextLocks, relSlash)
				}
			}
		}
		return nil
	})
	rep.Hygiene = ilang.ScanBrainHygiene(ilang.ScanHygieneOpts{
		Files:      mdFiles,
		KnownDoors: knownDoors,
	})
	if strict && rep.Hygiene != nil && (len(rep.Hygiene.MissingEdges) > 0 || len(rep.Hygiene.Decays) > 0 || len(rep.Hygiene.StaleFiles) > 0) {
		rep.OK = false
	}
	return rep, nil
}

// HandoffReviewResult classifies a cross-model handoff/CURRENT.md update before it replaces HEAD.
type HandoffReviewResult struct {
	Status            string                  `json:"status"` // clean | for_owner | rejected
	Reasons           []string                `json:"reasons,omitempty"`
	PreviousProgress  *ilang.ProgressEntry    `json:"previousProgress,omitempty"`
	CandidateProgress *ilang.ProgressEntry    `json:"candidateProgress,omitempty"`
	DroppedSections   []string                `json:"droppedSections,omitempty"`
	Validation        *ilang.ValidationResult `json:"validation,omitempty"`
	OverlayApplied    bool                    `json:"overlayApplied,omitempty"`
	MergedMarkdown    string                  `json:"mergedMarkdown,omitempty"`
	ReplacedBlocks    int                     `json:"replacedBlocks,omitempty"`
	AddedBlocks       int                     `json:"addedBlocks,omitempty"`
	KeptBlocks        int                     `json:"keptBlocks,omitempty"`
	HandoffOwnerValid bool                    `json:"handoffOwnerValid"`
	HandoffSeq        uint64                  `json:"handoffSeq,omitempty"`
	Downgrades        []string                `json:"downgrades,omitempty"`
}

// HandoffReviewOpts configures full block-by-block, `--overlay`, provenance, and anti-replay handoff review.
type HandoffReviewOpts struct {
	Space              string
	OwnerPubHex        string
	MinHandoffSeq      uint64
	ExtraBoundaries    []string
	KnownRefutationIDs map[string]bool
	Overlay            bool
}

// ReviewHandoffCandidate performs deterministic block-by-block review of a candidate handoff/CURRENT.md
// against the currently committed handoff (preventing cross-model context loss or dropped unverified items).
func ReviewHandoffCandidate(currentMD, candidateMD string) (*HandoffReviewResult, error) {
	return ReviewHandoffCandidateExt(currentMD, candidateMD, HandoffReviewOpts{})
}

// ReviewHandoffCandidateExt performs deterministic block-by-block review with optional `--overlay` partial-block
// merging, BRC-100 Owner provenance verification, ::BOUNDARY enforcement, and monotonic handoff_seq replay protection.
func ReviewHandoffCandidateExt(currentMD, candidateMD string, opts HandoffReviewOpts) (*HandoffReviewResult, error) {
	if strings.TrimSpace(candidateMD) == "" {
		return &HandoffReviewResult{
			Status:  "rejected",
			Reasons: []string{"candidate handoff/CURRENT.md is empty"},
		}, nil
	}
	evalMD := candidateMD
	res := &HandoffReviewResult{
		Status:           "clean",
		PreviousProgress: ilang.LatestProgress(currentMD),
	}
	if opts.Overlay && strings.TrimSpace(currentMD) != "" {
		merged, rep, add, kept := ilang.OverlayDocumentBlocks(currentMD, candidateMD)
		evalMD = merged
		res.OverlayApplied = true
		res.MergedMarkdown = merged
		res.ReplacedBlocks = rep
		res.AddedBlocks = add
		res.KeptBlocks = kept
	}

	vr, err := ilang.Validate(evalMD, false)
	if err != nil {
		return nil, err
	}
	res.Validation = vr
	res.CandidateProgress = ilang.LatestProgress(evalMD)
	if !vr.OK {
		res.Status = "rejected"
		res.Reasons = append(res.Reasons, fmt.Sprintf("candidate failed offline iLang validation (%d errors)", vr.Errors))
		return res, nil
	}
	if res.CandidateProgress == nil {
		res.Status = "rejected"
		res.Reasons = append(res.Reasons, "candidate handoff/CURRENT.md is missing a ::PROGRESS{date|done|next|unverified} block")
		return res, nil
	}
	if err := ilang.ValidateProgress(*res.CandidateProgress); err != nil {
		res.Status = "rejected"
		res.Reasons = append(res.Reasons, err.Error())
		return res, nil
	}

	// Run cryptographic provenance, ::BOUNDARY, item-level transition, and monotonic handoff_seq anti-replay review.
	mutRev, mErr := ilang.ReviewBrainMutation(ilang.BrainMutationReviewOpts{
		Space:              opts.Space,
		RelPath:            BrainHandoffPath,
		OwnerPubHex:        opts.OwnerPubHex,
		BaseText:           currentMD,
		CandidateText:      evalMD,
		KnownRefutationIDs: opts.KnownRefutationIDs,
		MinHandoffSeq:      opts.MinHandoffSeq,
		ExtraBoundaries:    opts.ExtraBoundaries,
	})
	if mErr != nil {
		return nil, mErr
	}
	res.HandoffOwnerValid = mutRev.HandoffOwnerValid
	res.HandoffSeq = mutRev.HandoffSeq
	res.Downgrades = mutRev.Downgrades
	res.MergedMarkdown = mutRev.NormalizedText

	if mutRev.Status == "rejected" {
		res.Status = "rejected"
		res.Reasons = append(res.Reasons, mutRev.Rejects...)
		return res, nil
	}
	if len(mutRev.Flags) > 0 && !mutRev.HandoffOwnerValid {
		res.Status = "for_owner"
		res.Reasons = append(res.Reasons, mutRev.Flags...)
	}

	// Guard: Did the candidate drop existing non-empty Markdown heading sections?
	prevHeads := extractMarkdownHeadings(currentMD)
	candHeads := extractMarkdownHeadings(evalMD)
	for h := range prevHeads {
		if !candHeads[h] {
			res.DroppedSections = append(res.DroppedSections, h)
		}
	}
	if len(res.DroppedSections) > 0 && !res.HandoffOwnerValid {
		res.Status = "for_owner"
		res.Reasons = append(res.Reasons, fmt.Sprintf("candidate drops %d existing handoff section(s): %s", len(res.DroppedSections), strings.Join(res.DroppedSections, ", ")))
	}
	return res, nil
}

func hasPlaintextLockCallout(text string) bool {
	inFence := false
	for line := range strings.SplitSeq(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		if strings.HasPrefix(t, "> [!LOCK]") || strings.HasPrefix(t, "> [!ONLY-ME]") {
			return true
		}
	}
	return false
}

func extractMarkdownHeadings(md string) map[string]bool {
	out := make(map[string]bool)
	for line := range strings.SplitSeq(strings.ReplaceAll(md, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "## ") || strings.HasPrefix(t, "### ") {
			out[strings.ToLower(strings.TrimSpace(strings.TrimLeft(t, "#")))] = true
		}
	}
	return out
}

// ErrHandoffNeedsOwner signals that ReviewHandoffCandidate classified a candidate as for_owner or rejected.
var ErrHandoffNeedsOwner = errors.New("mdsync: handoff candidate requires owner confirmation or was rejected")

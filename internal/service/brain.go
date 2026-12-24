package service

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/receipt"

	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/ilang"
	"github.com/kryptokrates/nektar-memory/internal/ingest"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/mdsync"
)

// BrainSyncResult reports scaffolding + fragment-first ingest of a Mem-Forever compatible memory directory.
type BrainSyncResult struct {
	Space  string                   `json:"space"`
	Init   *mdsync.BrainInitReport  `json:"init,omitempty"`
	Ingest *ingest.Result           `json:"ingest,omitempty"`
	Check  *mdsync.BrainCheckReport `json:"check,omitempty"`
}

// SessionBootPacket holds the compact ~400-token iLang brain context injected at session start across all docked clients.
type SessionBootPacket struct {
	Space             string               `json:"space"`
	ApproxTokens      int                  `json:"approxTokens"`
	Bytes             int                  `json:"bytes"`
	Progress          *ilang.ProgressEntry `json:"progress,omitempty"`
	HandoffOwnerValid bool                 `json:"handoffOwnerValid"`
	HandoffSeq        uint64               `json:"handoffSeq,omitempty"`
	OwnerPubHex       string               `json:"ownerPubHex,omitempty"`
	IncludedPaths     []string             `json:"includedPaths,omitempty"`
	WithheldLocked    int                  `json:"withheldLocked,omitempty"`
	BootMarkdown      string               `json:"bootMarkdown"`
}

// HandoffCommitResult reports deterministic review, commit, and verifiable receipt stamping of handoff/CURRENT.md.
type HandoffCommitResult struct {
	Space          string                      `json:"space"`
	Branch         string                      `json:"branch"`
	Committed      bool                        `json:"committed"`
	Seq            int64                       `json:"seq,omitempty"`
	CommitHash     string                      `json:"commitHash,omitempty"`
	ReceiptToken   string                      `json:"receiptToken,omitempty"`
	ReceiptCallout string                      `json:"receiptCallout,omitempty"`
	Review         *mdsync.HandoffReviewResult `json:"review"`
}

// InitAndSyncMemory scaffolds a Mem-Forever compatible memory folder and immediately ingests it into
// ordered memory fragments (sealing any > [!LOCK] / [LOCK] blocks at CLKA Level 80 without mutating source files).
func (a *App) InitAndSyncBrain(ctx context.Context, rootDir, space, branch string, opts mdsync.BrainInitOptions) (*BrainSyncResult, error) {
	initRep, err := mdsync.InitBrainDir(rootDir, opts)
	if err != nil {
		return nil, err
	}
	targetSpace := strings.TrimSpace(space)
	if targetSpace == "" {
		targetSpace = mdsync.DeriveProjectMemoryName(rootDir)
	}
	ingRep, err := a.Ingest(ctx, ingest.Request{
		Source: rootDir,
		Repo:   targetSpace,
		Branch: branch,
	})
	if err != nil {
		return nil, err
	}
	checkRep, err := mdsync.CheckBrainDir(rootDir)
	if err != nil {
		return nil, err
	}
	return &BrainSyncResult{
		Space:  targetSpace,
		Init:   initRep,
		Ingest: ingRep,
		Check:  checkRep,
	}, nil
}

// ImportGitMemory imports an existing Mem-Forever directory into a nektar-memory Space (sealing [!LOCK] blocks at L80).
func (a *App) ImportGitBrain(ctx context.Context, brainDir, space, branch string) (*BrainSyncResult, error) {
	targetSpace := strings.TrimSpace(space)
	if targetSpace == "" {
		targetSpace = mdsync.DeriveProjectMemoryName(brainDir)
	}
	ingRep, err := a.Ingest(ctx, ingest.Request{
		Source: brainDir,
		Repo:   targetSpace,
		Branch: branch,
	})
	if err != nil {
		return nil, err
	}
	checkRep, _ := mdsync.CheckBrainDir(brainDir)
	return &BrainSyncResult{
		Space:  targetSpace,
		Ingest: ingRep,
		Check:  checkRep,
	}, nil
}

// ExportGitMemory exports a nektar-memory Space as a standard pure-Go Git repository (zero git binary needed)
// preserving Mem-Forever paths while keeping CLKA L80 Locked secrets redacted when includePrivate is false.
func (a *App) ExportGitBrain(ctx context.Context, space, branch, targetDir, actor string, includePrivate bool) (*memrepo.GitExportResult, error) {
	if strings.TrimSpace(targetDir) == "" {
		return nil, errors.New("service: targetDir is required for git-brain export")
	}
	principal := memengine.ShareableCapsulePrincipal()
	if includePrivate {
		if a.Judge != nil && a.Judge.PolicyGateEnabled() {
			if actor == "" {
				actor = "owner"
			}
			if _, err := a.Judge.CheckPolicyGate(ctx, "export", actor, space, branch); err != nil {
				return nil, err
			}
		}
		principal = memengine.OwnerPrincipal()
	}
	_, capObj, _, err := a.Engine.ExportMemoryPacket(ctx, memengine.ForwardMemoryPacketOpts{
		Repo:         space,
		Branch:       branch,
		Principal:    &principal,
		DisallowBorg: !includePrivate,
		OwnerSync:    includePrivate,
	})
	if err != nil {
		return nil, err
	}
	absDir, err := filepath.Abs(strings.TrimSpace(targetDir))
	if err != nil {
		return nil, err
	}
	return memrepo.ExportGitWorkspace(absDir, capObj, a.Objects)
}

// BuildSessionBootPacket assembles the compact ~400-token iLang boot context (BRAIN.md, handoff/CURRENT.md,
// soul/, memory/MEMORY.md) from a Space without leaking CLKA L80 Locked secrets.
func (a *App) BuildSessionBootPacket(ctx context.Context, space string, maxBytes int) (*SessionBootPacket, error) {
	targetSpace := strings.TrimSpace(space)
	if targetSpace == "" {
		targetSpace = memengine.PersonalSpace
	}
	if maxBytes <= 0 {
		maxBytes = 1800 // ~400-450 tokens
	}
	recalled, err := a.Engine.Recall(ctx, memengine.RecallInput{
		Shard:                targetSpace,
		Limit:                64,
		AllowUnanchoredDraft: true,
		Principal:            memengine.OwnerPrincipal(),
	})
	if err != nil {
		return nil, err
	}
	recalled = a.applyRecallFreshnessPolicy(ctx, RecallOptions{Space: targetSpace}, recalled)

	priorityPaths := []string{
		mdsync.BrainHandoffPath,
		mdsync.BrainEntryPath,
		mdsync.BrainSoulPath,
		mdsync.BrainAgentPath,
		mdsync.BrainIndexPath,
	}
	byPath, withheldLocked := reconstructSpaceFiles(recalled)

	var b strings.Builder
	pkt := &SessionBootPacket{
		Space:          targetSpace,
		WithheldLocked: withheldLocked,
		OwnerPubHex:    a.OwnerProvenancePubHex(ctx),
	}
	fmt.Fprintf(&b, "<!-- nektar-memory boot packet | space=%s | locked_withheld=%d -->\n", targetSpace, withheldLocked)

	for _, p := range priorityPaths {
		txt, ok := lookupCaseInsensitive(byPath, p)
		if !ok || strings.TrimSpace(txt) == "" {
			continue
		}
		if p == mdsync.BrainHandoffPath {
			if prog := ilang.LatestProgress(txt); prog != nil {
				pkt.Progress = prog
				if parsedProg, pErr := core.ParseHandoffProgressBlock(prog.Raw); pErr == nil {
					pkt.HandoffSeq = parsedProg.HandoffSeq
					if pkt.OwnerPubHex != "" {
						if _, vErr := core.VerifyFreshSignedHandoffProgress(pkt.OwnerPubHex, targetSpace, prog.Raw, a.GetHandoffSeqFloor(targetSpace), 0); vErr == nil {
							pkt.HandoffOwnerValid = true
						}
					}
				}
			}
		}
		section := fmt.Sprintf("### %s\n%s\n\n", p, strings.TrimSpace(txt))
		if b.Len()+len(section) > maxBytes {
			remain := maxBytes - b.Len()
			if remain > 60 {
				b.WriteString(section[:remain-18])
				b.WriteString("\n...[truncated]\n\n")
				pkt.IncludedPaths = append(pkt.IncludedPaths, p)
			}
			break
		}
		b.WriteString(section)
		pkt.IncludedPaths = append(pkt.IncludedPaths, p)
	}

	pkt.BootMarkdown = strings.TrimSpace(b.String())
	pkt.Bytes = len(pkt.BootMarkdown)
	pkt.ApproxTokens = (pkt.Bytes + 3) / 4
	return pkt, nil
}

func reconstructSpaceFiles(recalled []memengine.RecalledFragment) (map[string]string, int) {
	// Keep latest seq for each distinct (basePath, sectionPath), then reassemble sections in ascending seq order.
	latestByFull := make(map[string]memengine.RecalledFragment)
	withheldLocked := 0
	for _, r := range recalled {
		if r.Level >= memengine.LockedNoteLevel {
			withheldLocked++
			continue
		}
		normPath := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(r.Path)), "./")
		if normPath == "" {
			continue
		}
		if prev, ok := latestByFull[normPath]; !ok || r.Seq > prev.Seq {
			latestByFull[normPath] = r
		}
	}
	grouped := make(map[string][]memengine.RecalledFragment)
	for normPath, frag := range latestByFull {
		basePath, _, _ := strings.Cut(normPath, "#")
		grouped[basePath] = append(grouped[basePath], frag)
	}
	out := make(map[string]string, len(grouped))
	for base, frags := range grouped {
		sort.Slice(frags, func(i, j int) bool { return frags[i].Seq < frags[j].Seq })
		// If a newer full-file commit (without `#` section suffix) exists, prefer it when it is strictly newer than chunks.
		var latestWhole *memengine.RecalledFragment
		for i := range frags {
			p := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(frags[i].Path)), "./")
			if !strings.Contains(p, "#") {
				latestWhole = &frags[i]
			}
		}
		if latestWhole != nil && latestWhole.Seq == frags[len(frags)-1].Seq {
			out[base] = strings.TrimSpace(latestWhole.Text)
			continue
		}
		parts := make([]string, 0, len(frags))
		for _, f := range frags {
			if t := strings.TrimSpace(f.Text); t != "" {
				parts = append(parts, t)
			}
		}
		out[base] = strings.Join(parts, "\n\n")
	}
	return out, withheldLocked
}

func lookupCaseInsensitive(m map[string]string, key string) (string, bool) {
	if v, ok := m[key]; ok {
		return v, true
	}
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return "", false
}

// ReviewAndCommitHandoff reviews a candidate handoff/CURRENT.md against HEAD before committing it,
// emitting a verifiable nektarr1.* receipt callout for the accepted milestone.
func (a *App) ReviewAndCommitHandoff(
	ctx context.Context,
	clientID, space, branch, candidateMD string,
	acceptForOwner, autoAnchor bool,
) (*HandoffCommitResult, error) {
	return a.ReviewAndCommitHandoffExt(ctx, clientID, space, branch, candidateMD, false, acceptForOwner, autoAnchor)
}

// ReviewAndCommitHandoffExt supports `--overlay` partial block merging alongside full provenance,
// ::BOUNDARY, and monotonic `handoff_seq` replay enforcement.
func (a *App) ReviewAndCommitHandoffExt(
	ctx context.Context,
	clientID, space, branch, candidateMD string,
	overlay, acceptForOwner, autoAnchor bool,
) (*HandoffCommitResult, error) {
	targetSpace := strings.TrimSpace(space)
	if targetSpace == "" {
		targetSpace = memengine.PersonalSpace
	}
	if strings.TrimSpace(branch) == "" {
		branch = "main"
	}

	currentMD, soulBounds, knownIDs := a.loadSpaceContextForProvenance(ctx, targetSpace, branch, mdsync.BrainHandoffPath)
	rev, err := mdsync.ReviewHandoffCandidateExt(currentMD, candidateMD, mdsync.HandoffReviewOpts{
		Space:              targetSpace,
		OwnerPubHex:        a.OwnerProvenancePubHex(ctx),
		MinHandoffSeq:      a.GetHandoffSeqFloor(targetSpace),
		ExtraBoundaries:    soulBounds,
		KnownRefutationIDs: knownIDs,
		Overlay:            overlay,
	})
	if err != nil {
		return nil, err
	}
	out := &HandoffCommitResult{
		Space:  targetSpace,
		Branch: branch,
		Review: rev,
	}
	if rev.Status == "rejected" || (rev.Status == "for_owner" && !acceptForOwner) {
		return out, nil
	}

	commitMD := candidateMD
	if strings.TrimSpace(rev.MergedMarkdown) != "" {
		commitMD = rev.MergedMarkdown
	}
	remRes, err := a.Remember(ctx, clientID, memengine.RememberInput{
		Shard:         targetSpace,
		Branch:        branch,
		Path:          mdsync.BrainHandoffPath,
		Text:          commitMD,
		CommitMessage: "handoff: update CURRENT.md (verified ::PROGRESS)",
		Level:         memengine.DefaultPrivateNoteLevel,
		AutoAnchor:    autoAnchor,
	})
	if err != nil {
		return nil, err
	}
	out.Committed = true
	out.Seq = remRes.Seq
	out.CommitHash = remRes.CommitHash

	// Stamp a verifiable nektarr1.* receipt citing the committed handoff milestone!
	quoteText := candidateMD
	if rev.CandidateProgress != nil && rev.CandidateProgress.Raw != "" {
		quoteText = rev.CandidateProgress.Raw
	}
	if ga, gErr := a.Engine.GroundedAnswer(ctx, memengine.GroundedAnswerInput{
		Claims: []receipt.Claim{{
			Text: quoteText,
			Cites: []receipt.FragmentRef{{
				Shard: targetSpace,
				Seq:   remRes.Seq,
			}},
		}},
		Principal:            guard.Principal{Type: "Agent", ID: "handoff:" + clientID, Level: memengine.DefaultPrivateNoteLevel},
		AllowUnanchoredDraft: true,
		AutoAnchor:           autoAnchor,
	}); gErr == nil && ga != nil && ga.ReceiptToken != "" {
		out.ReceiptToken = ga.ReceiptToken
		out.ReceiptCallout = judgebridge.FormatReceiptCallout("HANDOFF", ga.ReceiptToken, ga.VerifyURL)
	}
	return out, nil
}

// BrainPastePacket holds the self-contained no-tool web-chat message (`docs/PASTE.md` protocol)
// with secret-free door metadata and `{{UNHARVESTED ...}}` token masking.
type BrainPastePacket struct {
	Space         string `json:"space"`
	Branch        string `json:"branch"`
	Lang          string `json:"lang"`
	Bytes         int    `json:"bytes"`
	ApproxTokens  int    `json:"approxTokens"`
	DoorsCount    int    `json:"doorsCount"`
	MaskedSecrets int    `json:"maskedSecrets"`
	PasteText     string `json:"pasteText"`
}

// BuildBrainPastePacket builds the single-message brain context for a zero-tool chat AI (`opening + card + --- +
// handoff declaration blocks + --- + secret-free doors summary`). Decrypted `bsecret://` values are NEVER included.
func (a *App) BuildBrainPastePacket(ctx context.Context, space, branch, overrideHandoffMD, requestedLang string) (*BrainPastePacket, error) {
	targetSpace := strings.TrimSpace(space)
	if targetSpace == "" {
		targetSpace = memengine.PersonalSpace
	}
	if strings.TrimSpace(branch) == "" {
		branch = "main"
	}
	handoffMD := strings.TrimSpace(overrideHandoffMD)
	if handoffMD == "" {
		handoffMD, _, _ = a.loadSpaceContextForProvenance(ctx, targetSpace, branch, mdsync.BrainHandoffPath)
	}
	if strings.TrimSpace(handoffMD) == "" {
		return nil, errors.New("service: handoff/CURRENT.md is empty or not found in space")
	}

	var doorMetas []ilang.PasteDoorMeta
	if a.DB != nil && a.Port != nil {
		dm := doors.NewManager(a.DB, a.Port, bstack.NewGroupRegistry())
		if st := dm.Status(targetSpace); st != nil && len(st.Doors) > 0 {
			names := make([]string, 0, len(st.Doors))
			for k := range st.Doors {
				names = append(names, k)
			}
			sort.Strings(names)
			for _, k := range names {
				de := st.Doors[k]
				lastVer := "none"
				if de.LastVerifiedAt > 0 {
					lastVer = time.Unix(de.LastVerifiedAt, 0).UTC().Format("2006-01-02")
				}
				doorMetas = append(doorMetas, ilang.PasteDoorMeta{
					Name:         de.Name,
					Door:         de.Door,
					Kind:         de.Kind,
					Scope:        de.Scope,
					Top:          de.Top,
					LastVerified: lastVer,
					Stale:        de.Stale,
					RecoverHint:  de.RecoverHint,
				})
			}
		}
	}

	bundle, err := ilang.BuildPasteBundle(handoffMD, requestedLang, doorMetas)
	if err != nil {
		return nil, err
	}
	maskedText, maskedCnt := doors.MaskKeyTokensForLog(bundle.Text)
	return &BrainPastePacket{
		Space:         targetSpace,
		Branch:        branch,
		Lang:          bundle.Lang,
		Bytes:         len(maskedText),
		ApproxTokens:  (len(maskedText) + 3) / 4,
		DoorsCount:    bundle.DoorsCount,
		MaskedSecrets: maskedCnt,
		PasteText:     maskedText,
	}, nil
}

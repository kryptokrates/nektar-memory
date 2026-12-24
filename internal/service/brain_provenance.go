package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"

	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/fraglaw"
	"github.com/kryptokrates/nektar-memory/internal/ilang"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/mdsync"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

// ErrBrainProvenanceRejected is returned fail-closed when a write violates #1 Provenance, ::BOUNDARY,
// monotonic handoff_seq anti-replay, or ::EXCLUDE refutation rules.
var ErrBrainProvenanceRejected = errors.New("service: brain provenance or boundary rule violated (fail-closed)")

// OwnerProvenancePubHex returns this node's BRC-100 provenance compressed public key hex (`Protocol: "nektar provenance"`).
func (a *App) OwnerProvenancePubHex(ctx context.Context) string {
	if a == nil || a.Port == nil {
		return ""
	}
	pub, err := a.Port.SigningPubKeyHex(ctx)
	if err != nil {
		return ""
	}
	return pub
}

func normSpaceKey(space string) string {
	s := strings.ToLower(strings.TrimSpace(space))
	if s == "" {
		return memengine.PersonalSpace
	}
	return s
}

// GetHandoffSeqFloor replays the monotonic anti-replay floor for signed ::PROGRESS blocks from __policies__.
func (a *App) GetHandoffSeqFloor(space string) uint64 {
	if a == nil {
		return 0
	}
	return fraglaw.ReadHandoffSeqFloor(a.DB, space)
}

// AdvanceHandoffSeqFloor monotonically commits a signed handoff-seq-floor fragment to __policies__.
func (a *App) AdvanceHandoffSeqFloor(ctx context.Context, space string, minSeq uint64) (uint64, error) {
	if a == nil || a.DB == nil {
		return minSeq, nil
	}
	sp, next := normSpaceKey(space), max(minSeq, a.GetHandoffSeqFloor(space))
	if err := fraglaw.CommitHandoffSeqFloor(ctx, a.Engine, sp, next); err != nil {
		return next, err
	}
	if a.Judge != nil && a.Judge.Configured() {
		ownerPub := a.OwnerProvenancePubHex(ctx)
		if jErr := a.Judge.AdvanceDoorHandoffSeq(ctx, sp, next, ownerPub); jErr != nil {
			_ = a.DB.SetKV("judge_handoff_seq_pending:"+sp, strconv.FormatUint(next, 10))
		} else {
			_ = a.DB.DeleteKV("judge_handoff_seq_pending:" + sp)
		}
	}
	return next, nil
}

func (a *App) loadSpaceContextForProvenance(ctx context.Context, space, branch, exactRelPath string) (baseText string, soulBoundaries []string, knownIDs map[string]bool) {
	knownIDs = make(map[string]bool)
	if a == nil || a.Engine == nil {
		return "", nil, knownIDs
	}
	if strings.TrimSpace(branch) == "" {
		branch = "main"
	}
	// Populate known @DOOR identifiers from the Space's doors hall.
	dm := doors.NewManager(a.DB, a.Port, bstack.NewGroupRegistry())
	if st := dm.Status(space); st != nil {
		for k := range st.Doors {
			norm := core.NormalizeDoorIdentifier(k)
			if norm != "" {
				knownIDs[norm] = true
			}
		}
	}

	recalled, err := a.Engine.Recall(ctx, memengine.RecallInput{
		Shard:                space,
		Branch:               branch,
		Limit:                256,
		AllowUnanchoredDraft: true,
		Principal:            memengine.OwnerPrincipal(),
	})
	if err != nil {
		return "", nil, knownIDs
	}

	targetNorm := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(exactRelPath)), "./")
	var latestExactSeq int64
	for _, r := range recalled {
		p := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(r.Path)), "./")
		if targetNorm != "" && strings.EqualFold(p, targetNorm) && r.Seq >= latestExactSeq {
			latestExactSeq = r.Seq
			baseText = r.Text
		}
		if strings.HasPrefix(strings.ToLower(p), "log/") && strings.HasSuffix(strings.ToLower(p), ".md") {
			dateStem := strings.TrimSuffix(filepath.Base(p), filepath.Ext(p))
			knownIDs["log:"+dateStem] = true
			knownIDs[dateStem] = true
		}
	}

	files, _ := reconstructSpaceFiles(recalled)
	if targetNorm != "" && baseText == "" && !strings.Contains(targetNorm, "#") {
		if txt, ok := lookupCaseInsensitive(files, targetNorm); ok {
			baseText = txt
		}
	}
	for pathKey, content := range files {
		blocks := ilang.ParseDocumentBlocks(content)
		isSoul := strings.EqualFold(pathKey, mdsync.BrainSoulPath)
		for _, db := range blocks {
			switch db.Parsed.Kind {
			case "BOUNDARY":
				if isSoul {
					if nv := strings.TrimSpace(db.Parsed.KV["never"]); nv != "" {
						soulBoundaries = append(soulBoundaries, nv)
					}
				}
			case "FACT":
				if k := strings.TrimSpace(db.Parsed.KV["key"]); k != "" {
					knownIDs[k] = true
					knownIDs[strings.ToUpper(k)] = true
				}
			case "EVIDENCE":
				if q := strings.TrimSpace(db.Parsed.KV["q"]); q != "" {
					knownIDs["q:"+q] = true
				}
			case "STATE", "GENE":
				if ent := strings.TrimPrefix(strings.TrimSpace(db.Parsed.Entity), "@"); ent != "" {
					knownIDs[ent] = true
					knownIDs[strings.ToUpper(ent)] = true
				}
			}
		}
	}
	return baseText, soulBoundaries, knownIDs
}

// checkAndNormalizeBrainWrite validates in against #1 Provenance & Boundary rules (used by BOTH Engine hook and App.Remember).
func (a *App) checkAndNormalizeBrainWrite(ctx context.Context, in *memengine.RememberInput) error {
	if a == nil || in == nil || in.Level >= memengine.LockedNoteLevel {
		return nil
	}
	if err := a.checkPathlessWriteGovernance(ctx, in); err != nil {
		return err
	}
	space := strings.TrimSpace(in.Shard)
	if space == "" {
		space = memengine.PersonalSpace
	}
	pLower := strings.ToLower(strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(in.Path)), "./"))
	needFullCtx := strings.EqualFold(in.Class, "handoff") || pLower == "handoff/current.md" || strings.Contains(strings.ToUpper(in.Text), "::EXCLUDE")
	var (
		baseText   string
		soulBounds []string
		knownIDs   map[string]bool
	)
	if needFullCtx {
		baseText, soulBounds, knownIDs = a.loadSpaceContextForProvenance(ctx, space, in.Branch, in.Path)
	} else {
		baseText = a.loadExactPathTextForProvenance(ctx, space, in.Branch, in.Path)
		if !strings.Contains(in.Text, "::") && !strings.Contains(baseText, "::") {
			return nil
		}
	}
	rev, err := ilang.ReviewBrainMutation(ilang.BrainMutationReviewOpts{
		Space:              space,
		RelPath:            in.Path,
		Class:              in.Class,
		OwnerPubHex:        a.OwnerProvenancePubHex(ctx),
		BaseText:           baseText,
		CandidateText:      in.Text,
		KnownRefutationIDs: knownIDs,
		MinHandoffSeq:      a.GetHandoffSeqFloor(space),
		ExtraBoundaries:    soulBounds,
	})
	if err != nil {
		return err
	}
	if rev.Status == "rejected" {
		return fmt.Errorf("%w: %s", ErrBrainProvenanceRejected, strings.Join(rev.Rejects, "; "))
	}
	in.Text = rev.NormalizedText
	if rev.HandoffOwnerValid && rev.HandoffSeq > 0 {
		_, _ = a.AdvanceHandoffSeqFloor(ctx, space, rev.HandoffSeq)
	}
	return nil
}

// SignHandoffResult summarizes BRC-100 Owner signing of handoff/CURRENT.md (and any ::BOUNDARY blocks inside).
type SignHandoffResult struct {
	Space        string `json:"space"`
	Branch       string `json:"branch"`
	OwnerPubHex  string `json:"ownerPubHex"`
	HandoffSeq   uint64 `json:"handoffSeq"`
	ExpiresAt    string `json:"expiresAt"`
	SignedBlocks int    `json:"signedBlocks"`
	SignedMD     string `json:"signedMarkdown"`
	Committed    bool   `json:"committed"`
	Seq          int64  `json:"seq,omitempty"`
	CommitHash   string `json:"commitHash,omitempty"`
	ReceiptToken string `json:"receiptToken,omitempty"`
}

// SignBrainDocument signs all `::PROGRESS`, `::BOUNDARY`, and `@OWNER` `::DECIDE` tombstone blocks in markdownText
// using this node's BRC-100 provenance key, assigning the next monotonic `handoff_seq` and `expires` window.
func (a *App) SignBrainDocument(
	ctx context.Context,
	space, markdownText, scopeOverride string,
	ttl time.Duration,
) (signedMD, ownerPub string, nextSeq uint64, expiresISO string, signedCount int, err error) {
	if a == nil || a.Port == nil {
		return "", "", 0, "", 0, errors.New("service: BRC-100 wallet port unavailable for signing")
	}
	targetSpace := normSpaceKey(space)
	if ttl <= 0 {
		ttl = 7 * 24 * time.Hour
	}
	expiresISO = time.Now().UTC().Add(ttl).Format(time.RFC3339)

	nl := "\n"
	if strings.Contains(markdownText, "\r\n") {
		nl = "\r\n"
	}
	norm := strings.ReplaceAll(markdownText, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	blocks := ilang.ParseDocumentBlocks(norm)

	floor := a.GetHandoffSeqFloor(targetSpace)
	for _, b := range blocks {
		if b.Parsed.Kind == "PROGRESS" {
			if p, pErr := core.ParseHandoffProgressBlock(b.Parsed.Raw); pErr == nil && p.HandoffSeq > floor {
				floor = p.HandoffSeq
			}
		}
	}
	nextSeq = floor + 1

	for _, b := range blocks {
		overrides := map[string]string{"by": "owner_confirmed"}
		switch b.Parsed.Kind {
		case "PROGRESS":
			overrides["handoff_seq"] = strconv.FormatUint(nextSeq, 10)
			overrides["expires"] = expiresISO
			if sc := strings.TrimSpace(scopeOverride); sc != "" {
				overrides["scope"] = sc
			}
		case "BOUNDARY":
			delete(b.Parsed.KV, "when")
		case "DECIDE":
			if !strings.EqualFold(strings.TrimSpace(b.Parsed.Entity), "@OWNER") {
				continue
			}
		default:
			continue
		}
		rawToSign := core.FormatProvenanceBlock(b.Parsed)
		signedLine, pubHex, sErr := a.Port.SignProvenanceBlock(ctx, targetSpace, rawToSign, overrides)
		if sErr != nil {
			return "", "", 0, "", 0, sErr
		}
		ownerPub = pubHex
		lines[b.StartLine] = signedLine
		signedCount++
	}
	if signedCount == 0 {
		return "", "", 0, "", 0, errors.New("service: no ::PROGRESS, ::BOUNDARY, or ::DECIDE{@OWNER} blocks found to sign")
	}
	return strings.Join(lines, nl), ownerPub, nextSeq, expiresISO, signedCount, nil
}

// SignAndCommitHandoff signs handoff/CURRENT.md (either supplied markdownText or the latest committed CURRENT.md)
// with the Owner's BRC-100 wallet, bumps `handoff_seq` monotonically, pins the Owner key on the Rules,
// and commits the signed handoff into the Space.
func (a *App) SignAndCommitHandoff(
	ctx context.Context,
	space, branch, markdownText, scopeOverride string,
	ttl time.Duration,
	autoAnchor bool,
) (*SignHandoffResult, error) {
	targetSpace := strings.TrimSpace(space)
	if targetSpace == "" {
		targetSpace = memengine.PersonalSpace
	}
	if strings.TrimSpace(branch) == "" {
		branch = "main"
	}
	srcMD := strings.TrimSpace(markdownText)
	if srcMD == "" {
		baseText, _, _ := a.loadSpaceContextForProvenance(ctx, targetSpace, branch, mdsync.BrainHandoffPath)
		if strings.TrimSpace(baseText) == "" {
			return nil, errors.New("service: no existing handoff/CURRENT.md found in space to sign")
		}
		srcMD = baseText
	}

	signedMD, ownerPub, seqNum, expISO, count, err := a.SignBrainDocument(ctx, targetSpace, srcMD, scopeOverride, ttl)
	if err != nil {
		return nil, err
	}
	if _, err := a.AdvanceHandoffSeqFloor(ctx, targetSpace, seqNum); err != nil {
		return nil, err
	}
	hc, err := a.ReviewAndCommitHandoffExt(ctx, "owner", targetSpace, branch, signedMD, false, true, autoAnchor)
	if err != nil {
		return nil, err
	}
	if !hc.Committed {
		reason := "handoff rejected"
		if hc.Review != nil && len(hc.Review.Reasons) > 0 {
			reason = strings.Join(hc.Review.Reasons, "; ")
		}
		return nil, fmt.Errorf("service: signed handoff commit rejected: %s", reason)
	}
	return &SignHandoffResult{
		Space:        targetSpace,
		Branch:       branch,
		OwnerPubHex:  ownerPub,
		HandoffSeq:   seqNum,
		ExpiresAt:    expISO,
		SignedBlocks: count,
		SignedMD:     signedMD,
		Committed:    true,
		Seq:          hc.Seq,
		CommitHash:   hc.CommitHash,
		ReceiptToken: hc.ReceiptToken,
	}, nil
}

// HandoffCloseResult reports archiving a closed handoff and advancing the anti-replay `handoff_seq` floor.
type HandoffCloseResult struct {
	Space          string `json:"space"`
	Branch         string `json:"branch"`
	ArchivedPath   string `json:"archivedPath"`
	NewFloorSeq    uint64 `json:"newFloorSeq"`
	FreshCommitSeq int64  `json:"freshCommitSeq"`
}

// CloseAndArchiveHandoff archives `handoff/CURRENT.md` to `handoff/archive/YYYY-MM-DD-<slug>.md`,
// advances `handoff_seq_floor` to `closed_seq + 1` (permanently invalidating old signed ::PROGRESS blocks
// against replay in both nektar-memory and the Rules), and opens a fresh unsigned `handoff/CURRENT.md`.
func (a *App) CloseAndArchiveHandoff(ctx context.Context, space, branch, slug, nextTask string) (*HandoffCloseResult, error) {
	targetSpace := strings.TrimSpace(space)
	if targetSpace == "" {
		targetSpace = memengine.PersonalSpace
	}
	if strings.TrimSpace(branch) == "" {
		branch = "main"
	}
	curMD, _, _ := a.loadSpaceContextForProvenance(ctx, targetSpace, branch, mdsync.BrainHandoffPath)
	if strings.TrimSpace(curMD) == "" {
		return nil, errors.New("service: handoff/CURRENT.md does not exist in space")
	}

	maxSeq := a.GetHandoffSeqFloor(targetSpace)
	for _, b := range ilang.ParseDocumentBlocks(curMD) {
		if b.Parsed.Kind == "PROGRESS" {
			if p, pErr := core.ParseHandoffProgressBlock(b.Parsed.Raw); pErr == nil && p.HandoffSeq > maxSeq {
				maxSeq = p.HandoffSeq
			}
		}
	}
	newFloor, err := a.AdvanceHandoffSeqFloor(ctx, targetSpace, maxSeq+1)
	if err != nil {
		return nil, err
	}

	cleanSlug := strings.TrimSpace(slug)
	if cleanSlug == "" {
		cleanSlug = targetSpace
	}
	cleanSlug = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, cleanSlug)
	today := time.Now().Format("2006-01-02")
	archPath := fmt.Sprintf("handoff/archive/%s-%s.md", today, cleanSlug)

	if _, err := a.Remember(ctx, "owner", memengine.RememberInput{
		Shard:         targetSpace,
		Branch:        branch,
		Path:          archPath,
		Text:          curMD,
		CommitMessage: fmt.Sprintf("handoff: archive %s (burn handoff_seq < %d)", archPath, newFloor),
		Level:         memengine.DefaultPrivateNoteLevel,
	}); err != nil {
		return nil, err
	}

	taskLine := strings.TrimSpace(nextTask)
	if taskLine == "" {
		taskLine = "Define next milestone"
	}
	freshProg := fmt.Sprintf("::PROGRESS{date:%s|done:Archived %s|next:%s|unverified:none|handoff_seq:%d|by:agent_inferred}",
		today, archPath, strings.ReplaceAll(taskLine, "|", "/"), newFloor)
	freshMD := fmt.Sprintf("# Current Handoff\n\n%s\n\n## Active Context\n\n- Previous handoff archived to `%s`.\n", freshProg, archPath)

	rem, err := a.Remember(ctx, "owner", memengine.RememberInput{
		Shard:         targetSpace,
		Branch:        branch,
		Path:          mdsync.BrainHandoffPath,
		Text:          freshMD,
		CommitMessage: fmt.Sprintf("handoff: open fresh CURRENT.md (seq %d)", newFloor),
		Level:         memengine.DefaultPrivateNoteLevel,
	})
	if err != nil {
		return nil, err
	}
	return &HandoffCloseResult{
		Space:          targetSpace,
		Branch:         branch,
		ArchivedPath:   archPath,
		NewFloorSeq:    newFloor,
		FreshCommitSeq: rem.Seq,
	}, nil
}

// ImportQuarantinedMemory imports an external Markdown file or directory under strict quarantine:
// foreign signatures are stripped, `::BOUNDARY` blocks become tentative `::FACT` advice, and output
// lands exclusively under `memory/imports/<source>-<date>.md` (never touching `soul/soul.md`).
func (a *App) ImportQuarantinedBrain(ctx context.Context, srcPath, sourceName, space, branch string) (*ilang.ImportQuarantineResult, error) {
	targetSpace := strings.TrimSpace(space)
	if targetSpace == "" {
		targetSpace = memengine.PersonalSpace
	}
	if strings.TrimSpace(branch) == "" {
		branch = "main"
	}
	info, err := os.Stat(srcPath)
	if err != nil {
		return nil, err
	}
	rawFiles := make(map[string]string)
	if !info.IsDir() {
		b, rErr := os.ReadFile(srcPath)
		if rErr != nil {
			return nil, rErr
		}
		rawFiles[filepath.Base(srcPath)] = string(b)
	} else {
		_ = filepath.WalkDir(srcPath, func(p string, d os.DirEntry, wErr error) error {
			if wErr != nil || d.IsDir() {
				return nil //nolint:nilerr // best-effort walk skips unreadable entries
			}
			if strings.Contains(filepath.ToSlash(p), "/.git/") || !strings.HasSuffix(strings.ToLower(d.Name()), ".md") {
				return nil
			}
			if strings.EqualFold(d.Name(), "MEMORY.md") {
				return nil
			}
			if b, rErr := os.ReadFile(p); rErr == nil {
				rel, _ := filepath.Rel(srcPath, p)
				rawFiles[filepath.ToSlash(rel)] = string(b)
			}
			return nil
		})
	}
	if len(rawFiles) == 0 {
		return nil, errors.New("service: no Markdown files found to import")
	}

	existingIDs := make(map[string]bool)
	if recalled, rErr := a.Engine.Recall(ctx, memengine.RecallInput{
		Shard:                targetSpace,
		Branch:               branch,
		Limit:                256,
		AllowUnanchoredDraft: true,
		Principal:            memengine.OwnerPrincipal(),
	}); rErr == nil {
		files, _ := reconstructSpaceFiles(recalled)
		for _, content := range files {
			for _, db := range ilang.ParseDocumentBlocks(content) {
				existingIDs[db.Parsed.BlockIdentityKey()] = true
			}
		}
	}

	qRes, err := ilang.QuarantineImportMarkdown(sourceName, time.Now().Format("2006-01-02"), rawFiles, existingIDs)
	if err != nil {
		return nil, err
	}
	if qRes.KeptBlocks == 0 {
		return qRes, nil
	}
	if _, err := a.Remember(ctx, "import:"+sourceName, memengine.RememberInput{
		Shard:         targetSpace,
		Branch:        branch,
		Path:          qRes.RelPath,
		Text:          qRes.Markdown,
		CommitMessage: fmt.Sprintf("import: quarantined %d block(s) from %s", qRes.KeptBlocks, sourceName),
		Level:         memengine.DefaultPrivateNoteLevel,
	}); err != nil {
		return nil, err
	}
	// Return qRes.IndexLine for owner review rather than attempting a blocked untrusted write to memory/MEMORY.md.
	return qRes, nil
}

// ErrDoorEscalatedPending indicates the Rules held the door unlock for attended operator approval.
var ErrDoorEscalatedPending = errors.New("doors: held in Rules (:18420) Attended ESCALATE queue awaiting operator approval")

// GovernedDoorUnlockRequest specifies Rules-gated Just-in-Time `bsecret://` door unlock.
type GovernedDoorUnlockRequest struct {
	Space          string   `json:"space"`
	Branch         string   `json:"branch,omitempty"`
	Vault          string   `json:"vault,omitempty"`
	DoorName       string   `json:"doorName"`
	CallerPubHex   string   `json:"callerPubHex,omitempty"`
	RequestedScope []string `json:"requestedScope,omitempty"`
	ApprovalTicket string   `json:"approvalTicket,omitempty"`
	ClientID       string   `json:"clientId,omitempty"`
}

// GovernedDoorUnlockResult reports either RAM-decrypted secret delivery (on PROVEN) or escalation metadata (zero secret).
type GovernedDoorUnlockResult struct {
	Verdict        string                              `json:"verdict"`
	Door           *doors.DoorEntry                    `json:"door,omitempty"`
	Value          string                              `json:"value,omitempty"`
	ReceiptToken   string                              `json:"receiptToken,omitempty"`
	EscalationID   string                              `json:"escalationId,omitempty"`
	EscalationKind string                              `json:"escalationKind,omitempty"`
	ExpiresAt      int64                               `json:"expiresAt,omitempty"`
	Reason         string                              `json:"reason,omitempty"`
	Judge          *judgebridge.DoorAdjudicateResponse `json:"judge,omitempty"`
}

// UnlockDoorGoverned enforces mandatory Rules (:18420) Mangle + Just-in-Time `next:` + `scope:` +
// BRC-100 signed `::PROGRESS` + Top-Door Attended ESCALATE gating (zero local bypass!).
func (a *App) UnlockDoorGoverned(ctx context.Context, req GovernedDoorUnlockRequest) (*GovernedDoorUnlockResult, error) {
	if a == nil || a.Judge == nil || !a.Judge.Configured() {
		return nil, doors.ErrJudgeRequiredForDoorUnlock
	}
	space := strings.TrimSpace(req.Space)
	vault := strings.TrimSpace(req.Vault)
	if space == "" && vault != "" {
		space = vault
	}
	if space == "" {
		space = "brain"
	}
	if vault == "" {
		vault = space
	}
	branch := strings.TrimSpace(req.Branch)
	if branch == "" {
		branch = "main"
	}

	mgr := doors.NewManager(a.DB, a.Port, bstack.NewGroupRegistry())
	de, hall, callerPub, err := mgr.VerifyMemberAndLookup(vault, req.DoorName, req.CallerPubHex)
	if err != nil {
		return nil, err
	}

	// Extract raw `::PROGRESS{...}` block line from committed `handoff/CURRENT.md` (zero booleans computed for Judge!).
	curMD, _, _ := a.loadSpaceContextForProvenance(ctx, space, branch, mdsync.BrainHandoffPath)
	rawProgress := ""
	for _, b := range ilang.ParseDocumentBlocks(curMD) {
		if b.Parsed.Kind == "PROGRESS" {
			rawProgress = b.Parsed.Raw
		}
	}

	jRes, jErr := a.Judge.AdjudicateDoorUnlock(ctx, judgebridge.DoorAdjudicateRequest{
		Space:             space,
		Vault:             hall.Vault,
		CallerPubHex:      callerPub,
		OwnerPubHex:       a.OwnerProvenancePubHex(ctx),
		DoorName:          de.Name,
		DoorTarget:        de.Door,
		DoorKind:          de.Kind,
		DoorScope:         de.Scope,
		GrantMode:         de.GrantMode,
		Top:               de.Top,
		RequestedScope:    req.RequestedScope,
		RawProgressBlock:  rawProgress,
		RevocationSMTRoot: hall.RevocationSMTRoot,
		ApprovalTicket:    strings.TrimSpace(req.ApprovalTicket),
	})
	if jRes != nil && strings.EqualFold(jRes.Verdict, "ESCALATED_PENDING_APPROVAL") {
		return &GovernedDoorUnlockResult{
			Verdict:        jRes.Verdict,
			Door:           de,
			EscalationID:   jRes.EscalationID,
			EscalationKind: jRes.EscalationKind,
			ExpiresAt:      jRes.ExpiresAt,
			Reason:         jRes.Reason,
			Judge:          jRes,
		}, ErrDoorEscalatedPending
	}
	if jErr != nil {
		return &GovernedDoorUnlockResult{
			Verdict: "DENIED",
			Door:    de,
			Reason:  jErr.Error(),
			Judge:   jRes,
		}, jErr
	}
	if jRes == nil || !strings.EqualFold(jRes.Verdict, "PROVEN") {
		reason := "Rules (:18420) did not return PROVEN"
		if jRes != nil && jRes.Reason != "" {
			reason = jRes.Reason
		}
		return &GovernedDoorUnlockResult{
			Verdict: "DENIED",
			Door:    de,
			Reason:  reason,
			Judge:   jRes,
		}, fmt.Errorf("doors: unlock rejected by Rules (:18420): %s", reason)
	}

	secretBytes, unlockedEntry, uErr := mgr.UnlockDoor(ctx, hall.Vault, de.Name, callerPub)
	if uErr != nil {
		return nil, uErr
	}
	secretStr := string(secretBytes)
	core.ZeroBytes(secretBytes)

	clientLabel := strings.TrimSpace(req.ClientID)
	if clientLabel == "" {
		clientLabel = "doors:" + callerPub[:12]
	}
	_ = a.Index.RecordAccess(ctx, memindex.AccessLogRecord{
		Client:  clientLabel,
		Op:      "unlock_door",
		Shard:   space,
		Tool:    "doors_unlock:" + de.Name,
		Receipt: jRes.ReceiptToken,
	})
	return &GovernedDoorUnlockResult{
		Verdict:      "PROVEN",
		Door:         unlockedEntry,
		Value:        secretStr,
		ReceiptToken: jRes.ReceiptToken,
		Judge:        jRes,
	}, nil
}

// IssueDoorOTP mints a single-use Owner-BRC-100-signed `nktotp1.*` OTP ticket for a Top Door.
func (a *App) IssueDoorOTP(ctx context.Context, space, vault, doorName string, ttl time.Duration) (string, int64, error) {
	mgr := doors.NewManager(a.DB, a.Port, bstack.NewGroupRegistry())
	var nonce [8]byte
	_, _ = rand.Read(nonce[:])
	if a.Judge != nil && a.Judge.Configured() {
		// Ensure Owner provenance key is pinned on the Rules before OTP verification.
		_, _ = a.AdvanceHandoffSeqFloor(ctx, space, a.GetHandoffSeqFloor(space))
	}
	return mgr.IssueOwnerOTPTicket(ctx, space, vault, doorName, ttl, hex.EncodeToString(nonce[:]))
}

// HarvestSpaceSecrets scans active non-locked fragments in `space` unconditionally by fragment
// Class/Level (never filtering by .md path prefixes), seals unencrypted secrets into
// `bsecret://<space>/<DOOR_NAME>`, and supersedes affected fragments with `{{DOOR_NAME}}` tokens.
func (a *App) HarvestSpaceSecrets(ctx context.Context, space, branch string, dryRun bool) (*doors.HarvestReport, error) {
	targetSpace := strings.TrimSpace(space)
	if targetSpace == "" {
		targetSpace = "brain"
	}
	if strings.TrimSpace(branch) == "" {
		branch = "main"
	}
	recalled, err := a.Engine.Recall(ctx, memengine.RecallInput{
		Shard:                targetSpace,
		Branch:               branch,
		Limit:                512,
		AllowUnanchoredDraft: true,
		Principal:            memengine.OwnerPrincipal(),
	})
	if err != nil {
		return nil, err
	}
	mgr := doors.NewManager(a.DB, a.Port, bstack.NewGroupRegistry())
	agg := &doors.HarvestReport{Vault: targetSpace, DryRun: dryRun}
	for _, r := range recalled {
		if r.Level >= memengine.LockedNoteLevel || r.Text == "" {
			continue
		}
		cls := strings.ToLower(strings.TrimSpace(r.Class))
		if cls == "evidence" || cls == "log" || cls == "retraction" {
			continue
		}
		label := fmt.Sprintf("%s#%d", targetSpace, r.Seq)
		updated, rep, hErr := doors.HarvestFragmentText(ctx, mgr, doors.FragmentHarvestInput{
			Vault:  targetSpace,
			Label:  label,
			Text:   r.Text,
			DryRun: dryRun,
		})
		if hErr != nil {
			return nil, hErr
		}
		agg.FilesScanned++
		if rep == nil || rep.FilesModified == 0 {
			continue
		}
		agg.FilesModified++
		agg.SecretsVaulted += rep.SecretsVaulted
		agg.Findings = append(agg.Findings, rep.Findings...)
		if !dryRun && updated != r.Text {
			if _, rErr := a.Remember(ctx, "owner", memengine.RememberInput{
				Shard:         targetSpace,
				Branch:        branch,
				Path:          r.Path,
				Class:         r.Class,
				Text:          updated,
				Refines:       []core.RefinementEdge{{TargetShard: targetSpace, TargetSeq: r.Seq, TargetHDP: r.HDP, TargetLeaf: r.Leaf, Kind: core.RefinementSupersedes}},
				CommitMessage: fmt.Sprintf("doors harvest: replace plaintext secret(s) in %s with {{DOOR}} tokens", label),
				Level:         r.Level,
			}); rErr != nil {
				return nil, rErr
			}
		}
	}
	return agg, nil
}

// ConfirmExcludeResult reports BRC-100 Owner promotion of an `::EXCLUDE` block into a confirmed `::FACT`
// while preserving the `::EXCLUDE` line as the permanent elimination audit trail.
type ConfirmExcludeResult struct {
	Space           string `json:"space"`
	Branch          string `json:"branch"`
	RelPath         string `json:"relPath"`
	ExcludeID       string `json:"excludeId"`
	LeftValue       string `json:"leftValue"`
	OpenGap         bool   `json:"openGap"`
	OwnerPubHex     string `json:"ownerPubHex,omitempty"`
	SignedExclude   string `json:"signedExclude"`
	SignedFact      string `json:"signedFact,omitempty"`
	Seq             int64  `json:"seq"`
	CommitHash      string `json:"commitHash"`
	UpdatedMarkdown string `json:"updatedMarkdown"`
}

// ConfirmBrainExclude locates `::EXCLUDE{<excludeID>|...}` (in localFilePath, explicit relPath, or across committed
// Space files), promotes `left:` into a BRC-100-owner-signed `::FACT{key:<id>|...|by:owner_confirmed}` line directly
// underneath the preserved `::EXCLUDE` trail, and commits the updated note into the Space.
func (a *App) ConfirmBrainExclude(
	ctx context.Context,
	space, branch, relPath, localFilePath, excludeID string,
	autoAnchor bool,
) (*ConfirmExcludeResult, error) {
	if a == nil || a.Port == nil {
		return nil, errors.New("service: BRC-100 wallet port unavailable for signing")
	}
	wantID := strings.TrimSpace(excludeID)
	if wantID == "" {
		return nil, errors.New("service: excludeID is required")
	}
	targetSpace := strings.TrimSpace(space)
	if targetSpace == "" {
		targetSpace = memengine.PersonalSpace
	}
	if strings.TrimSpace(branch) == "" {
		branch = "main"
	}

	var srcMD string
	targetRel := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(relPath)), "./")

	if lf := strings.TrimSpace(localFilePath); lf != "" {
		raw, err := os.ReadFile(lf)
		if err != nil {
			return nil, err
		}
		srcMD = string(raw)
		if targetRel == "" {
			normLF := filepath.ToSlash(lf)
			switch {
			case strings.HasSuffix(strings.ToLower(normLF), "handoff/current.md"):
				targetRel = mdsync.BrainHandoffPath
			case strings.Contains(strings.ToLower(normLF), "/memory/"):
				_, after, _ := strings.Cut(normLF, "/memory/")
				targetRel = "memory/" + after
			case strings.Contains(strings.ToLower(normLF), "/soul/"):
				_, after, _ := strings.Cut(normLF, "/soul/")
				targetRel = "soul/" + after
			default:
				targetRel = "memory/" + filepath.Base(normLF)
			}
		}
	} else if targetRel != "" {
		srcMD, _, _ = a.loadSpaceContextForProvenance(ctx, targetSpace, branch, targetRel)
		if strings.TrimSpace(srcMD) == "" {
			return nil, fmt.Errorf("service: %q not found in space %q", targetRel, targetSpace)
		}
	} else {
		recalled, err := a.Engine.Recall(ctx, memengine.RecallInput{
			Shard:                targetSpace,
			Branch:               branch,
			Limit:                256,
			AllowUnanchoredDraft: true,
			Principal:            memengine.OwnerPrincipal(),
		})
		if err != nil {
			return nil, err
		}
		files, _ := reconstructSpaceFiles(recalled)
		var candPaths []string
		for p := range files {
			candPaths = append(candPaths, p)
		}
		sort.Strings(candPaths)
		for _, p := range candPaths {
			if _, pErr := ilang.PromoteExcludeToFact(files[p], wantID, ""); pErr == nil {
				targetRel = p
				srcMD = files[p]
				break
			}
		}
		if srcMD == "" {
			return nil, fmt.Errorf("service: ::EXCLUDE block %q not found in space %q", wantID, targetSpace)
		}
	}

	today := time.Now().UTC().Format("2006-01-02")
	prom, err := ilang.PromoteExcludeToFact(srcMD, wantID, today)
	if err != nil {
		return nil, err
	}

	nl := "\n"
	if strings.Contains(prom.UpdatedMarkdown, "\r\n") {
		nl = "\r\n"
	}
	lines := strings.Split(strings.ReplaceAll(prom.UpdatedMarkdown, "\r\n", "\n"), "\n")

	signedExcl, ownerPub, err := a.Port.SignProvenanceBlock(ctx, normSpaceKey(targetSpace), lines[prom.ExcludeLineIndex], map[string]string{
		"by":   "owner_confirmed",
		"conf": "confirmed",
		"last": today,
	})
	if err != nil {
		return nil, err
	}
	lines[prom.ExcludeLineIndex] = signedExcl

	var signedFact string
	if !prom.OpenGap && prom.FactLineIndex >= 0 && prom.FactLineIndex < len(lines) {
		sf, _, fErr := a.Port.SignProvenanceBlock(ctx, normSpaceKey(targetSpace), lines[prom.FactLineIndex], map[string]string{
			"by":   "owner_confirmed",
			"conf": "confirmed",
			"last": today,
		})
		if fErr != nil {
			return nil, fErr
		}
		signedFact = sf
		lines[prom.FactLineIndex] = sf
	}
	finalMD := strings.Join(lines, nl)

	rem, err := a.Remember(ctx, "owner", memengine.RememberInput{
		Shard:         targetSpace,
		Branch:        branch,
		Path:          targetRel,
		Text:          finalMD,
		CommitMessage: fmt.Sprintf("exclude confirm: promote %s to owner-signed ::FACT", prom.ExcludeID),
		Level:         memengine.DefaultPrivateNoteLevel,
		AutoAnchor:    autoAnchor,
	})
	if err != nil {
		return nil, err
	}
	if lf := strings.TrimSpace(localFilePath); lf != "" {
		tmp := lf + ".confirm.tmp"
		if wErr := os.WriteFile(tmp, []byte(finalMD), 0o600); wErr == nil {
			_ = os.Rename(tmp, lf)
		}
	}
	return &ConfirmExcludeResult{
		Space:           targetSpace,
		Branch:          branch,
		RelPath:         targetRel,
		ExcludeID:       prom.ExcludeID,
		LeftValue:       prom.LeftValue,
		OpenGap:         prom.OpenGap,
		OwnerPubHex:     ownerPub,
		SignedExclude:   signedExcl,
		SignedFact:      signedFact,
		Seq:             rem.Seq,
		CommitHash:      rem.CommitHash,
		UpdatedMarkdown: finalMD,
	}, nil
}

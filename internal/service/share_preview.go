package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	authhttp "github.com/bsv-blockchain/go-sdk/auth/clients/authhttp"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/extract"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

type SharePreviewItem struct {
	Kind   string `json:"kind"`
	Label  string `json:"label"`
	Detail string `json:"detail,omitempty"`
}

type ShareRequest struct {
	Space             string  `json:"space,omitempty"`
	Branch            string  `json:"branch,omitempty"`
	SessionID         string  `json:"sessionId,omitempty"`
	Seq               int64   `json:"seq,omitempty"`
	Seqs              []int64 `json:"seqs,omitempty"`
	IncludeLineage    bool    `json:"includeLineage,omitempty"`
	DeliveryMode      string  `json:"deliveryMode,omitempty"` // public | context_e2e | vault_e2e
	OwnerVaultRelease bool    `json:"ownerVaultRelease,omitempty"`
	Title             string  `json:"title,omitempty"`
	Text              string  `json:"text,omitempty"`
	CWD               string  `json:"cwd,omitempty"`
	DryRun            bool    `json:"dryRun,omitempty"`
	HarvestSecrets    bool    `json:"harvestSecrets,omitempty"`
	WholeSpace        bool    `json:"wholeSpace,omitempty"`
	IncludeAgentNotes bool    `json:"includeAgentNotes,omitempty"`
	AllowDraft        bool    `json:"allowDraft,omitempty"`
	AutoAnchor        bool    `json:"autoAnchor,omitempty"`
	VerifyPortalURL   string  `json:"verifyPortalUrl,omitempty"`
	RecipientPubHex   string  `json:"recipientPubHex,omitempty"`
	FromHandle        string  `json:"fromHandle,omitempty"`
	ToHandle          string  `json:"toHandle,omitempty"`
	ViaHub            string  `json:"viaHub,omitempty"`
	OfferID           string  `json:"offerId,omitempty"`
	PaymentCommitment string  `json:"paymentCommitment,omitempty"`
	PaymentTxID       string  `json:"paymentTxid,omitempty"`
	PriceSats         uint64  `json:"priceSats,omitempty"`
	DeliverBbox       bool    `json:"deliverBbox,omitempty"`
	BboxHubURL        string  `json:"bboxHubUrl,omitempty"`
	BboxOffice        string  `json:"bboxOffice,omitempty"`
}

// ErrShareDiscardedDeadEnd blocks accidental sharing of an unresolved failing attempt as if it were a verified solution.
var ErrShareDiscardedDeadEnd = errors.New("share: session ended with an unresolved failure (discarded dead-end); pass -allow-draft to share as an open draft")

// ShareResult contains the two-column trust preview ("Shared" vs "KeptPrivate") plus the
// signed `nektar-memory-packet` JSON bundle when DryRun is false.
type ShareResult struct {
	OK                   bool               `json:"ok"`
	DryRun               bool               `json:"dryRun"`
	SourceSpace          string             `json:"sourceSpace"`
	ProofSpace           string             `json:"proofSpace,omitempty"`
	SessionID            string             `json:"sessionId,omitempty"`
	SourceSeq            int64              `json:"sourceSeq,omitempty"`
	SelectedSeqs         []int64            `json:"selectedSeqs,omitempty"`
	SharedSeq            int64              `json:"sharedSeq,omitempty"`
	MaxAccessLevel       int                `json:"maxAccessLevel,omitempty"`
	DeliveryMode         string             `json:"deliveryMode,omitempty"`
	Title                string             `json:"title"`
	Goal                 string             `json:"goal,omitempty"`
	Outcome              string             `json:"outcome,omitempty"`
	ResearchSteps        []string           `json:"researchSteps,omitempty"`
	FilesModified        []string           `json:"filesModified,omitempty"`
	VerificationRuns     []string           `json:"verificationRuns,omitempty"`
	DiscardedAttempts    []string           `json:"discardedAttempts,omitempty"`
	QualityTier          string             `json:"qualityTier,omitempty"`
	ExecutedFlow         string             `json:"executedFlow,omitempty"`
	SavedStepsEst        int                `json:"savedStepsEst,omitempty"`
	SignerPub            string             `json:"signerPub,omitempty"`
	ResolvedRecipientPub string             `json:"resolvedRecipientPub,omitempty"`
	BboxDelivered        bool               `json:"bboxDelivered,omitempty"`
	BboxEnvCommitHex     string             `json:"bboxEnvCommitHex,omitempty"`
	ReceiptToken         string             `json:"receiptToken,omitempty"`
	TimestampUnix        int64              `json:"timestampUnix"`
	ObservedUnix         int64              `json:"observedUnix,omitempty"`
	RecordedUnix         int64              `json:"recordedUnix,omitempty"`
	ConfirmedUnix        int64              `json:"confirmedUnix,omitempty"`
	Anchored             bool               `json:"anchored"`
	AnchorTxID           string             `json:"anchorTxid,omitempty"`
	Shared               []SharePreviewItem `json:"shared"`
	KeptPrivate          []SharePreviewItem `json:"keptPrivate"`
	SecretsScrubbed      int                `json:"secretsScrubbed"`
	LockedBlocksKept     int                `json:"lockedBlocksKept"`
	PrivateNotesKept     int                `json:"privateNotesKept"`
	SanitizedMarkdown    string             `json:"sanitizedMarkdown"`
	ArchiveSizeBytes     int                `json:"archiveSizeBytes,omitempty"`
	PacketBase64         string             `json:"packetBase64,omitempty"`
	ArchiveBytes         []byte             `json:"-"`
	TruthNote            string             `json:"truthNote"`
}

var (
	reLockCalloutBlock = regexp.MustCompile(`(?ms)^[ \t]*>\s*\[!(?:LOCK|ONLY[-_]ME)\][^\n]*(?:\n[ \t]*>[^\n]*)*\n?`)
	reLockCommentBlock = regexp.MustCompile(`(?is)<!--\s*nektar:(?:lock|only-me)\s*-->.*?<!--\s*/nektar:(?:lock|only-me)\s*-->`)
	reLockBracketBlock = regexp.MustCompile(`(?is)\[LOCK\].*?\[/LOCK\]`)
)

func stripLockedCalloutsForShare(md string) (cleaned string, count int) {
	norm := strings.ReplaceAll(md, "\r\n", "\n")
	replaceFn := func(match string) string {
		count++
		sum := sha256.Sum256([]byte(strings.TrimSpace(match)))
		return fmt.Sprintf("> [!LOCKED] Private block kept on author's device (sha256:%s)\n", hex.EncodeToString(sum[:8]))
	}
	cleaned = reLockCalloutBlock.ReplaceAllStringFunc(norm, replaceFn)
	cleaned = reLockCommentBlock.ReplaceAllStringFunc(cleaned, replaceFn)
	cleaned = reLockBracketBlock.ReplaceAllStringFunc(cleaned, replaceFn)
	return cleaned, count
}

func scrubAndHarvestShareMarkdown(
	ctx context.Context,
	app *App,
	vaultSpace string,
	rawMD string,
	cwd string,
	harvestToVault bool,
) (cleanMD string, secretFindings []doors.HarvestFinding, guardRedactions int, pathSanitized bool) {
	sanitized := extract.SanitizeHomePaths(rawMD, cwd)
	pathSanitized = sanitized != strings.TrimSpace(rawMD)

	var dm *doors.Manager
	if harvestToVault && app != nil && app.DB != nil && app.Port != nil {
		dm = doors.NewManager(app.DB, app.Port, bstack.NewGroupRegistry())
	}
	updated, rep, err := doors.HarvestFragmentText(ctx, dm, doors.FragmentHarvestInput{
		Vault:  vaultSpace,
		Label:  "share-preview",
		Text:   sanitized,
		DryRun: !harvestToVault || dm == nil,
	})
	work := sanitized
	if err == nil && rep != nil && len(rep.Findings) > 0 {
		secretFindings = rep.Findings
		if updated != "" {
			work = updated
		}
	}
	lines := strings.Split(strings.ReplaceAll(work, "\r\n", "\n"), "\n")
	for i, line := range lines {
		sr := guard.Scrub(line)
		if sr.Verdict == guard.ScrubBlocked || len(sr.BlockedRules) > 0 {
			guardRedactions++
			lines[i] = "[REDACTED-PRIVATE-SECRET]"
		} else if sr.Verdict == guard.ScrubRedacted && sr.SanitizedText != "" && sr.SanitizedText != line {
			guardRedactions++
			lines[i] = sr.SanitizedText
		}
	}
	return strings.TrimSpace(strings.Join(lines, "\n")) + "\n", secretFindings, guardRedactions, pathSanitized
}

func normalizeSelectedSeqs(seq int64, seqs []int64) []int64 {
	var out []int64
	if seq > 0 {
		out = append(out, seq)
	}
	for _, sq := range seqs {
		if sq > 0 && !slices.Contains(out, sq) {
			out = append(out, sq)
		}
	}
	return out
}

func (a *App) resolveShareCandidate(ctx context.Context, req ShareRequest) (
	space, title, rawBody string,
	cap *memindex.SessionCapsule,
	srcSeq int64,
	selectedSeqs []int64,
	maxSelectedLevel int,
	privateNotesInSpace, lockedNotesInSpace int,
	err error,
) {
	space = strings.TrimSpace(req.Space)
	selectedSeqs = normalizeSelectedSeqs(req.Seq, req.Seqs)
	if space == "" && strings.TrimSpace(req.CWD) != "" {
		if root := memengine.FindProjectRoot(req.CWD); root != "" {
			if slug := memengine.ProjectSlug(root); slug != "" {
				space = memengine.ProjectSpacePrefix + slug
			}
		}
	}
	if strings.TrimSpace(req.SessionID) != "" && a.Index != nil {
		c, sErr := a.Index.GetSessionCapsule(ctx, req.SessionID)
		if sErr != nil {
			return "", "", "", nil, 0, nil, 0, 0, 0, sErr
		}
		cap = c
		if space == "" {
			space = c.Space
		}
	}
	if space == "" {
		if a.Index != nil {
			if recent, _ := a.Index.SearchSessions(ctx, "", "", 6); len(recent) > 0 {
				chosen := recent[0]
				for _, cand := range recent {
					if !cand.IsDiscarded() {
						chosen = cand
						break
					}
				}
				space = chosen.Space
				if len(selectedSeqs) == 0 && strings.TrimSpace(req.Text) == "" {
					cap = &chosen
				}
			}
		}
		if space == "" {
			space = memengine.PersonalSpace
		}
	}

	branch := strings.TrimSpace(req.Branch)
	if branch == "" {
		branch = "main"
	}

	recalled, _ := a.Engine.Recall(ctx, memengine.RecallInput{
		Shard:                space,
		Branch:               branch,
		Limit:                250,
		AllowUnanchoredDraft: true,
		Principal:            memengine.OwnerPrincipal(),
	})
	var bodyParts []string
	for _, item := range recalled {
		isSelected := slices.Contains(selectedSeqs, item.Seq)
		if item.Level >= memengine.LockedNoteLevel {
			if !isSelected {
				lockedNotesInSpace++
			}
		} else if item.Level > memengine.MaxShareablePacketLevel && !isSelected && (cap == nil || item.Seq != cap.PromotedSeq) {
			privateNotesInSpace++
		}
		if isSelected {
			if srcSeq == 0 {
				srcSeq = item.Seq
			}
			if item.Level > maxSelectedLevel {
				maxSelectedLevel = item.Level
			}
			if strings.TrimSpace(item.Text) != "" {
				bodyParts = append(bodyParts, strings.TrimSpace(item.Text))
			}
		}
	}
	if len(bodyParts) == 0 && len(selectedSeqs) > 0 && a.DB != nil {
		bodyParts, srcSeq, maxSelectedLevel = a.loadSelectedSeqPlaintexts(ctx, space, selectedSeqs, srcSeq, maxSelectedLevel)
	}
	if len(bodyParts) > 0 {
		rawBody = strings.Join(bodyParts, "\n\n---\n\n")
	}

	if rawBody == "" && cap == nil && strings.TrimSpace(req.Text) == "" && len(recalled) > 0 {
		for _, item := range recalled {
			if item.Level < memengine.LockedNoteLevel && strings.TrimSpace(item.Text) != "" {
				rawBody = item.Text
				srcSeq = item.Seq
				selectedSeqs = []int64{item.Seq}
				maxSelectedLevel = item.Level
				if privateNotesInSpace > 0 {
					privateNotesInSpace--
				}
				break
			}
		}
	}

	if strings.TrimSpace(req.Text) != "" {
		rawBody = req.Text
	} else if rawBody == "" && cap != nil {
		if cap.PromotedSeq > 0 {
			srcSeq = cap.PromotedSeq
			selectedSeqs = []int64{cap.PromotedSeq}
			if rec, gErr := a.DB.GetFragment(space, cap.PromotedSeq); gErr == nil {
				maxSelectedLevel = rec.Level
				if plain, ok := a.Engine.OpenFragmentPlaintext(ctx, rec, memengine.OpenPlaintextOpts{Principal: memengine.OwnerPrincipal()}); ok && len(plain) > 0 {
					rawBody = string(plain)
				}
			}
		}
		if rawBody == "" {
			rawBody = cap.FormatMarkdown()
		}
	} else if rawBody == "" && a.Index != nil {
		if recent, _ := a.Index.SearchSessions(ctx, "", space, 6); len(recent) > 0 {
			chosen := recent[0]
			for _, cand := range recent {
				if !cand.IsDiscarded() {
					chosen = cand
					break
				}
			}
			cap = &chosen
			srcSeq = chosen.PromotedSeq
			if srcSeq > 0 {
				selectedSeqs = []int64{srcSeq}
			}
			rawBody = chosen.FormatMarkdown()
		}
	}

	if strings.TrimSpace(rawBody) == "" {
		return "", "", "", nil, 0, nil, 0, 0, 0, errors.New("share: no note or work session found to share (pass -session, -seq, -space, or -text)")
	}
	title = strings.TrimSpace(req.Title)
	if title == "" {
		title = firstHeadingOrStem("", rawBody)
	}
	if title == "" || title == "Untitled Note" {
		if cap != nil && strings.TrimSpace(cap.PromptGoal) != "" {
			title = cap.PromptGoal
		} else {
			title = "Verified Agent Memory (" + space + ")"
		}
	}
	return space, title, rawBody, cap, srcSeq, selectedSeqs, maxSelectedLevel, privateNotesInSpace, lockedNotesInSpace, nil
}

func (a *App) loadSelectedSeqPlaintexts(ctx context.Context, space string, selectedSeqs []int64, srcSeq int64, maxLevel int) ([]string, int64, int) {
	var parts []string
	for _, sq := range selectedSeqs {
		rec, err := a.DB.GetFragment(space, sq)
		if err != nil || rec.Forgotten {
			continue
		}
		if srcSeq == 0 {
			srcSeq = rec.Seq
		}
		if rec.Level > maxLevel {
			maxLevel = rec.Level
		}
		if plain, ok := a.Engine.OpenFragmentPlaintext(ctx, rec, memengine.OpenPlaintextOpts{Principal: memengine.OwnerPrincipal()}); ok && len(plain) > 0 {
			parts = append(parts, strings.TrimSpace(string(plain)))
		}
	}
	return parts, srcSeq, maxLevel
}

// Share builds a transparent two-column preview ("What is shared" vs "What stays private"),
// scrubs secrets on public listings, exports exact `space#seq` fragments directly from their real Space
// (never mutating `OriginShard#OriginSeq` into fake `proof-xxxx` spaces), and optionally delivers E2E via LightBSV `boxrec`.
func (a *App) Share(ctx context.Context, req ShareRequest) (*ShareResult, error) {
	if a == nil || a.Engine == nil {
		return nil, errors.New("share: memory app unavailable")
	}
	space, title, rawBody, cap, srcSeq, selectedSeqs, maxSelectedLevel, privNotes, lockedNotes, err := a.resolveShareCandidate(ctx, req)
	if err != nil {
		return nil, err
	}
	if cap != nil && cap.IsDiscarded() && !req.AllowDraft {
		return nil, ErrShareDiscardedDeadEnd
	}
	if maxSelectedLevel >= memengine.LockedNoteLevel && !req.OwnerVaultRelease {
		return nil, memengine.ErrMemoryPacketLockedVaultForbidden
	}

	var resolvedRecipientPub, resolvedToHandle, resolvedHub, resolvedOffice string
	if rawRecip := strings.TrimSpace(req.RecipientPubHex); rawRecip != "" {
		kr, kErr := bstack.ResolveEdgeKeyRef(ctx, rawRecip, bstack.EdgeKeyRefOptions{
			Network:     a.Network,
			DataDir:     a.DataDir,
			PinOnDomain: true,
		})
		if kErr != nil {
			return nil, fmt.Errorf("share: resolve recipient %q: %w", rawRecip, kErr)
		}
		resolvedRecipientPub = kr.PubHex
		resolvedToHandle = firstNonEmptyStr(req.ToHandle, kr.Acct, kr.Alias)
		resolvedHub = kr.HostURL
		resolvedOffice = kr.BboxOffice
	}
	effPayCommit := strings.TrimSpace(req.PaymentCommitment)
	if effPayCommit == "" && strings.TrimSpace(req.PaymentTxID) != "" {
		cHex, _, cErr := bstack.ComputeBboxPaymentCommitment(req.PaymentTxID, nil)
		if cErr != nil {
			return nil, cErr
		}
		effPayCommit = cHex
	}

	mode := strings.ToLower(strings.TrimSpace(req.DeliveryMode))
	if mode == "" {
		switch {
		case maxSelectedLevel >= memengine.LockedNoteLevel:
			mode = "vault_e2e"
		case maxSelectedLevel >= memengine.DefaultPrivateNoteLevel && resolvedRecipientPub != "":
			mode = "context_e2e"
		default:
			mode = "public"
		}
	}
	// Never downgrade a stored Vault (80) or Context (25) fragment to public plaintext mode.
	switch {
	case maxSelectedLevel >= memengine.LockedNoteLevel:
		mode = "vault_e2e"
	case maxSelectedLevel >= memengine.DefaultPrivateNoteLevel && mode == "public" && strings.TrimSpace(req.Text) == "":
		mode = "context_e2e"
	}

	var cleanMD string
	var findings []doors.HarvestFinding
	var extraRedactions, inlineLocks int
	var pathSanitized bool
	if mode == "vault_e2e" && req.OwnerVaultRelease {
		cleanMD = rawBody
	} else {
		var noLocksMD string
		noLocksMD, inlineLocks = stripLockedCalloutsForShare(rawBody)
		cleanMD, findings, extraRedactions, pathSanitized = scrubAndHarvestShareMarkdown(
			ctx, a, space, noLocksMD, req.CWD, req.HarvestSecrets && !req.DryRun,
		)
	}

	now := time.Now().Unix()
	signerPub := ""
	if a.Port != nil {
		signerPub, _ = a.Port.SigningPubKeyHex(ctx)
		if signerPub == "" {
			signerPub = a.Port.IdentityPubHex()
		}
	}

	out := &ShareResult{
		OK:                   true,
		DryRun:               req.DryRun,
		SourceSpace:          space,
		SourceSeq:            srcSeq,
		SelectedSeqs:         selectedSeqs,
		MaxAccessLevel:       maxSelectedLevel,
		DeliveryMode:         mode,
		Title:                firstHeadingOrStem("", cleanMD),
		SignerPub:            signerPub,
		ResolvedRecipientPub: resolvedRecipientPub,
		TimestampUnix:        now,
		RecordedUnix:         now,
		SecretsScrubbed:      len(findings) + extraRedactions,
		LockedBlocksKept:     inlineLocks + lockedNotes,
		PrivateNotesKept:     privNotes,
		SanitizedMarkdown:    cleanMD,
		TruthNote:            receipt.TruthNote,
	}
	if out.Title == "" || out.Title == "Untitled Note" || strings.TrimSpace(req.Title) != "" {
		out.Title = title
	}
	if cap != nil {
		out.SessionID = cap.SessionID
		if cap.UpdatedUnix > 0 {
			out.ObservedUnix = cap.UpdatedUnix
		}
		goalNoLocks, _ := stripLockedCalloutsForShare(cap.PromptGoal)
		cleanGoal, _, _, _ := scrubAndHarvestShareMarkdown(ctx, a, space, goalNoLocks, req.CWD, false)
		outcomeNoLocks, _ := stripLockedCalloutsForShare(cap.OutcomeSummary)
		cleanOutcome, _, _, _ := scrubAndHarvestShareMarkdown(ctx, a, space, outcomeNoLocks, req.CWD, false)
		out.Goal = strings.TrimSpace(cleanGoal)
		out.Outcome = strings.TrimSpace(cleanOutcome)
		out.ResearchSteps = cap.ResearchSteps
		out.FilesModified = cap.FilesModified
		out.VerificationRuns = cap.VerificationRuns
		out.DiscardedAttempts = cap.DiscardedAttempts
		out.QualityTier = cap.QualityTier
		out.ExecutedFlow = extract.FormatExecutedChain(cap.ResearchSteps, cap.FilesModified, cap.VerificationRuns, cap.DiscardedAttempts)
		out.SavedStepsEst = cap.SavedStepsEst
		out.ReceiptToken = cap.ReceiptToken
	}

	out.Shared = append(out.Shared, SharePreviewItem{Kind: "title", Label: out.Title})
	if mode == "context_e2e" || mode == "vault_e2e" {
		out.Shared = append(out.Shared, SharePreviewItem{
			Kind:  "e2e_boundary",
			Label: "Public Hub sees redacted teaser & hash commitment only; payload seals E2E to verified buyer",
		})
	}
	if len(selectedSeqs) > 0 {
		refs := make([]string, 0, len(selectedSeqs))
		for _, sq := range selectedSeqs {
			refs = append(refs, fmt.Sprintf("%s#%d", space, sq))
		}
		out.Shared = append(out.Shared, SharePreviewItem{
			Kind:  "fragments",
			Label: "Exact fragments: " + strings.Join(refs, ", "),
		})
	}
	if len(out.ResearchSteps) > 0 || len(out.FilesModified) > 0 || len(out.VerificationRuns) > 0 {
		out.Shared = append(out.Shared, SharePreviewItem{
			Kind: "work_steps",
			Label: fmt.Sprintf("%d research source(s) · %d file(s) updated · %d check(s) run",
				len(out.ResearchSteps), len(out.FilesModified), len(out.VerificationRuns)),
		})
	}
	if out.Outcome != "" {
		sum := out.Outcome
		if len(sum) > 120 {
			sum = sum[:117] + "..."
		}
		out.Shared = append(out.Shared, SharePreviewItem{Kind: "outcome", Label: "Verified outcome: " + sum})
	}
	if signerPub != "" && len(signerPub) >= 16 {
		out.Shared = append(out.Shared, SharePreviewItem{
			Kind:  "provenance",
			Label: "Origin signature & TransferHop lineage (" + signerPub[:16] + "...)",
		})
	}

	for _, f := range findings {
		action := "scrubbed -> " + f.Placeholder
		if req.HarvestSecrets && !req.DryRun {
			action = "moved to encrypted Secret Door " + f.URI
		}
		out.KeptPrivate = append(out.KeptPrivate, SharePreviewItem{
			Kind: "secret_redacted", Label: fmt.Sprintf("%s (%s) - %s", f.DoorName, f.Kind, action), Detail: f.Path,
		})
	}
	if extraRedactions > 0 {
		out.KeptPrivate = append(out.KeptPrivate, SharePreviewItem{
			Kind: "secret_redacted", Label: fmt.Sprintf("%d inline credential/token pattern(s) scrubbed from text", extraRedactions),
		})
	}
	if out.LockedBlocksKept > 0 {
		out.KeptPrivate = append(out.KeptPrivate, SharePreviewItem{
			Kind: "locked_callout", Label: fmt.Sprintf("%d locked (> [!LOCK]) note/block(s) kept encrypted on this device", out.LockedBlocksKept),
		})
	}
	if privNotes > 0 {
		out.KeptPrivate = append(out.KeptPrivate, SharePreviewItem{
			Kind: "private_note_withheld", Label: fmt.Sprintf("%d unselected private workspace note(s) in %q excluded", privNotes, space),
		})
	}
	if pathSanitized {
		out.KeptPrivate = append(out.KeptPrivate, SharePreviewItem{
			Kind: "path_sanitized", Label: "Local machine home-directory paths stripped to clean workspace paths",
		})
	}
	if req.WholeSpace && !req.IncludeAgentNotes {
		keptSeqs, skippedUnverified := a.filterWholeSpaceVerifiedAndPrimarySeqs(ctx, space)
		if len(keptSeqs) > 0 {
			selectedSeqs, out.SelectedSeqs = keptSeqs, keptSeqs
		}
		if skippedUnverified > 0 {
			out.KeptPrivate = append(out.KeptPrivate, SharePreviewItem{
				Kind:  "unverified_excluded",
				Label: fmt.Sprintf("%d unverified AI note(s) kept local (pass includeAgentNotes=true to include)", skippedUnverified),
			})
		}
	}
	if len(out.KeptPrivate) == 0 {
		out.KeptPrivate = append(out.KeptPrivate, SharePreviewItem{
			Kind: "clean", Label: "No secrets or private paths detected; raw wallet keys never leave this device",
		})
	}
	if req.DryRun {
		return out, nil
	}

	exportSpace := space
	exportBranch := firstNonEmptyStr(req.Branch, "main")
	var filterSeqs []int64

	// Direct real-Space selective export: whenever existing fragments are selected (and no ad-hoc raw Text
	// or inline secret redaction requires synthesizing a scrubbed replacement), export directly from `space`
	// so `OriginShard#OriginSeq` and `Refines` DAG edges stay 100% intact across users!
	if !req.WholeSpace {
		if len(selectedSeqs) > 0 && strings.TrimSpace(req.Text) == "" && out.SecretsScrubbed == 0 && inlineLocks == 0 {
			filterSeqs = selectedSeqs
			out.SharedSeq = selectedSeqs[0]
		} else {
			remLevel := 0
			switch mode {
			case "vault_e2e":
				remLevel = memengine.LockedNoteLevel
			case "context_e2e":
				remLevel = memengine.DefaultPrivateNoteLevel
			default:
				if maxSelectedLevel > 0 && maxSelectedLevel < memengine.LockedNoteLevel {
					remLevel = maxSelectedLevel
				}
			}
			rem, rErr := a.Remember(ctx, "share", memengine.RememberInput{
				Shard:         space,
				Branch:        exportBranch,
				Path:          fmt.Sprintf("shared/card-%d.md", now),
				Text:          cleanMD,
				Class:         "proof_card",
				Public:        mode == "public" && remLevel == 0,
				Level:         remLevel,
				CommitMessage: "Publish verifiable MemoryPacket: " + out.Title,
				AutoAnchor:    req.AutoAnchor,
			})
			if rErr != nil {
				return nil, rErr
			}
			filterSeqs = []int64{rem.Seq}
			out.SharedSeq = rem.Seq
			out.AnchorTxID = rem.AnchorTxID
			out.Anchored = rem.AnchorTxID != ""
			if out.ReceiptToken == "" {
				out.ReceiptToken = a.mintPromotedWorkReceipt(ctx, space, rem.Seq, cleanMD)
			}
		}
	} else if !req.IncludeAgentNotes && len(selectedSeqs) > 0 {
		filterSeqs = selectedSeqs
	}

	expRes, _, bundleBytes, err := a.Engine.ExportMemoryPacket(ctx, memengine.ForwardMemoryPacketOpts{
		Repo:                   exportSpace,
		Branch:                 exportBranch,
		FilterSeqs:             filterSeqs,
		IncludeLineage:         req.IncludeLineage,
		AllowOwnerVaultRelease: req.OwnerVaultRelease && maxSelectedLevel >= memengine.LockedNoteLevel,
		RecipientPubHex:        resolvedRecipientPub,
		PaymentCommitment:      effPayCommit,
		FromHandle:             strings.TrimSpace(req.FromHandle),
		ToHandle:               resolvedToHandle,
		ViaHub:                 firstNonEmptyStr(req.ViaHub, req.BboxHubURL, resolvedHub),
		OfferID:                strings.TrimSpace(req.OfferID),
	})
	if err != nil {
		return nil, err
	}
	out.ArchiveBytes = bundleBytes
	out.ArchiveSizeBytes = len(bundleBytes)
	if len(bundleBytes) > 0 {
		out.PacketBase64 = base64.StdEncoding.EncodeToString(bundleBytes)
	}
	if expRes != nil && expRes.AnchorCount > 0 {
		out.Anchored = true
	}

	if req.DeliverBbox {
		if resolvedRecipientPub == "" {
			return nil, errors.New("share: -deliver requires a recipient (-to <handle|alias|pubkey>)")
		}
		if err := a.deliverPacketViaBbox(ctx, req, out, resolvedRecipientPub, resolvedHub, resolvedOffice); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (a *App) deliverPacketViaBbox(
	ctx context.Context,
	req ShareRequest,
	out *ShareResult,
	recipientPub, resolvedHub, resolvedOffice string,
) error {
	if a.Port == nil || a.Port.WalletInterface() == nil {
		return errors.New("share: local wallet sealer unavailable for bbox delivery")
	}
	office := bstack.NormalizeBboxOffice(firstNonEmptyStr(req.BboxOffice, resolvedOffice, "default"))
	_, envCBOR, _, err := bstack.SealBboxHandoffEnvelope(ctx, a.Port.WalletInterface(), bstack.SealBboxHandoffInput{
		Office:       office,
		Box:          bstack.BboxBoxHandoff,
		FromPub:      a.Port.IdentityPubHex(),
		ToPub:        recipientPub,
		SenderHandle: strings.TrimSpace(req.FromHandle),
		Kind:         bstack.BboxHandoffKindMemoryPacket,
		Space:        out.SourceSpace,
		Title:        out.Title,
		PriceSats:    req.PriceSats,
		PacketBytes:  out.ArchiveBytes,
		PaymentTxID:  strings.TrimSpace(req.PaymentTxID),
	})
	if err != nil {
		return fmt.Errorf("share: seal bbox envelope: %w", err)
	}
	sum := sha256.Sum256(envCBOR)
	commitHex := hex.EncodeToString(sum[:])

	hubTarget := strings.TrimSpace(firstNonEmptyStr(req.BboxHubURL, resolvedHub))
	if dirPath, isDir := strings.CutPrefix(hubTarget, "dir:"); isDir {
		cleanDir := filepath.Clean(strings.TrimSpace(dirPath))
		if err := os.MkdirAll(cleanDir, 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(cleanDir, commitHex+".cbor"), envCBOR, 0o600); err != nil {
			return err
		}
		out.BboxDelivered = true
		out.BboxEnvCommitHex = commitHex
		return nil
	}
	if hubTarget == "" && a.Discovery != nil {
		if hosts := a.Discovery.ActiveHosts(); len(hosts) > 0 {
			hubTarget = hosts[0]
		}
	}
	if hubTarget == "" {
		return errors.New("share: no Overlay Hub URL available for bbox delivery (pass -hub)")
	}
	af := authhttp.New(a.Port.WalletInterface())
	remoteCommit, err := bstack.SubmitBboxFastlaneEnvelope(ctx, af, hubTarget, office, envCBOR, nil)
	if err != nil {
		return err
	}
	out.BboxDelivered = true
	out.BboxEnvCommitHex = firstNonEmptyStr(remoteCommit, commitHex)
	return nil
}

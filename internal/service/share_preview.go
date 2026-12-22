package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"

	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/extract"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

// SharePreviewItem describes one concrete element in the "What is shared" or "What stays private" column.
type SharePreviewItem struct {
	Kind   string `json:"kind"`
	Label  string `json:"label"`
	Detail string `json:"detail,omitempty"`
}

// ShareRequest configures a secret-safe Share Preview or Proof Card export.
type ShareRequest struct {
	Space           string `json:"space,omitempty"`
	Branch          string `json:"branch,omitempty"`
	SessionID       string `json:"sessionId,omitempty"`
	Seq             int64  `json:"seq,omitempty"`
	Title           string `json:"title,omitempty"`
	Text            string `json:"text,omitempty"`
	CWD             string `json:"cwd,omitempty"`
	DryRun          bool   `json:"dryRun,omitempty"`
	HarvestSecrets  bool   `json:"harvestSecrets,omitempty"`
	WholeSpace      bool   `json:"wholeSpace,omitempty"`
	AllowDraft      bool   `json:"allowDraft,omitempty"`
	AutoAnchor      bool   `json:"autoAnchor,omitempty"`
	VerifyPortalURL string `json:"verifyPortalUrl,omitempty"`
}

// ErrShareDiscardedDeadEnd blocks accidental sharing of an unresolved failing attempt as if it were a verified solution.
var ErrShareDiscardedDeadEnd = errors.New("share: session ended with an unresolved failure (discarded dead-end); pass -allow-draft to share as an open draft")

// ShareResult contains the two-column trust preview ("Shared" vs "KeptPrivate") plus the
// 1-click offline Proof Card URL and signed `.zip` archive when DryRun is false.
type ShareResult struct {
	OK               bool               `json:"ok"`
	DryRun           bool               `json:"dryRun"`
	SourceSpace      string             `json:"sourceSpace"`
	ProofSpace       string             `json:"proofSpace,omitempty"`
	SessionID        string             `json:"sessionId,omitempty"`
	SourceSeq        int64              `json:"sourceSeq,omitempty"`
	SharedSeq        int64              `json:"sharedSeq,omitempty"`
	Title            string             `json:"title"`
	Goal             string             `json:"goal,omitempty"`
	Outcome          string             `json:"outcome,omitempty"`
	ResearchSteps     []string           `json:"researchSteps,omitempty"`
	FilesModified     []string           `json:"filesModified,omitempty"`
	VerificationRuns  []string           `json:"verificationRuns,omitempty"`
	DiscardedAttempts []string           `json:"discardedAttempts,omitempty"`
	QualityTier       string             `json:"qualityTier,omitempty"`
	ExecutedFlow      string             `json:"executedFlow,omitempty"`
	SavedStepsEst     int                `json:"savedStepsEst,omitempty"`
	SignerPub        string             `json:"signerPub,omitempty"`
	ReceiptToken     string             `json:"receiptToken,omitempty"`
	TimestampUnix    int64              `json:"timestampUnix"`
	ObservedUnix     int64              `json:"observedUnix,omitempty"`
	RecordedUnix     int64              `json:"recordedUnix,omitempty"`
	ConfirmedUnix    int64              `json:"confirmedUnix,omitempty"`
	Anchored         bool               `json:"anchored"`
	AnchorTxID       string             `json:"anchorTxid,omitempty"`
	Shared           []SharePreviewItem `json:"shared"`
	KeptPrivate      []SharePreviewItem `json:"keptPrivate"`
	SecretsScrubbed  int                `json:"secretsScrubbed"`
	LockedBlocksKept int                `json:"lockedBlocksKept"`
	PrivateNotesKept int                `json:"privateNotesKept"`
	SanitizedMarkdown string            `json:"sanitizedMarkdown"`
	ProofCardURL     string             `json:"proofCardUrl,omitempty"`
	ArchiveSizeBytes int                `json:"archiveSizeBytes,omitempty"`
	ArchiveBytes     []byte             `json:"-"`
	TruthNote        string             `json:"truthNote"`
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
	rewritten, rep, err := doors.HarvestMarkdownMap(
		ctx,
		dm,
		vaultSpace,
		map[string]string{"memory/share.md": sanitized},
		!harvestToVault || dm == nil,
	)
	work := sanitized
	if err == nil && rep != nil && len(rep.Findings) > 0 {
		secretFindings = rep.Findings
		if updated, ok := rewritten["memory/share.md"]; ok {
			work = updated
		}
	}

	// Second pass: run nektar-core/guard.Scrub line-by-line so high-entropy / private-key tokens
	// outside key=value syntax can never slip through into a shared Proof Card.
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

func (a *App) resolveShareCandidate(ctx context.Context, req ShareRequest) (
	space string,
	title string,
	rawBody string,
	cap *memindex.SessionCapsule,
	srcSeq int64,
	privateNotesInSpace int,
	lockedNotesInSpace int,
	err error,
) {
	space = strings.TrimSpace(req.Space)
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
			return "", "", "", nil, 0, 0, 0, sErr
		}
		cap = c
		if space == "" {
			space = c.Space
		}
	}
	if space == "" {
		// Pick most recent non-discarded session's Space if available, else personal.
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
				if req.Seq == 0 && strings.TrimSpace(req.Text) == "" {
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

	// Count private (L25) and locked (L80) notes in the source Space that remain strictly local.
	if recalled, rErr := a.Engine.Recall(ctx, memengine.RecallInput{
		Shard:                space,
		Branch:               branch,
		Limit:                250,
		AllowUnanchoredDraft: true,
		Principal:            memengine.OwnerPrincipal(),
	}); rErr == nil {
		for _, item := range recalled {
			if item.Level >= memengine.LockedNoteLevel {
				lockedNotesInSpace++
			} else if item.Level > memengine.MaxShareableCapsuleLevel && item.Seq != req.Seq && (cap == nil || item.Seq != cap.PromotedSeq) {
				privateNotesInSpace++
			}
			if req.Seq > 0 && item.Seq == req.Seq {
				rawBody = item.Text
				srcSeq = item.Seq
			}
		}
		if rawBody == "" && cap == nil && strings.TrimSpace(req.Text) == "" && len(recalled) > 0 {
			// Default to the newest non-locked note in the Space.
			for _, item := range recalled {
				if item.Level < memengine.LockedNoteLevel && strings.TrimSpace(item.Text) != "" {
					rawBody = item.Text
					srcSeq = item.Seq
					if privateNotesInSpace > 0 {
						privateNotesInSpace--
					}
					break
				}
			}
		}
	}

	if strings.TrimSpace(req.Text) != "" {
		rawBody = req.Text
	} else if rawBody == "" && cap != nil {
		if cap.PromotedSeq > 0 {
			srcSeq = cap.PromotedSeq
			if rec, gErr := a.DB.GetFragment(space, cap.PromotedSeq); gErr == nil {
				if plain, ok := a.Engine.OpenFragmentPlaintext(ctx, rec, memengine.OpenPlaintextOpts{
					Principal: memengine.OwnerPrincipal(),
				}); ok && len(plain) > 0 {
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
			rawBody = chosen.FormatMarkdown()
		}
	}

	if strings.TrimSpace(rawBody) == "" {
		return "", "", "", nil, 0, 0, 0, errors.New("share: no note or work session found to share (pass -session, -seq, -space, or -text)")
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
	return space, title, rawBody, cap, srcSeq, privateNotesInSpace, lockedNotesInSpace, nil
}

// Share builds a transparent two-column preview ("What is shared" vs "What stays private"),
// scrubs all secrets and `> [!LOCK]` blocks fail-closed, and (when !req.DryRun) mints a signed,
// self-contained offline Proof Card archive & `.proof.html` payload.
func (a *App) Share(ctx context.Context, req ShareRequest) (*ShareResult, error) {
	if a == nil || a.Engine == nil {
		return nil, errors.New("share: memory app unavailable")
	}
	space, title, rawBody, cap, srcSeq, privNotes, lockedNotes, err := a.resolveShareCandidate(ctx, req)
	if err != nil {
		return nil, err
	}
	if cap != nil && cap.IsDiscarded() && !req.AllowDraft {
		return nil, ErrShareDiscardedDeadEnd
	}

	noLocksMD, inlineLocks := stripLockedCalloutsForShare(rawBody)
	cleanMD, findings, extraRedactions, pathSanitized := scrubAndHarvestShareMarkdown(
		ctx, a, space, noLocksMD, req.CWD, req.HarvestSecrets && !req.DryRun,
	)

	now := time.Now().Unix()
	signerPub := ""
	if a.Port != nil {
		signerPub = a.Port.IdentityPubHex()
	}

	out := &ShareResult{
		OK:                true,
		DryRun:            req.DryRun,
		SourceSpace:       space,
		SourceSeq:         srcSeq,
		Title:             firstHeadingOrStem("", cleanMD),
		SignerPub:         signerPub,
		TimestampUnix:     now,
		RecordedUnix:      now,
		SecretsScrubbed:   len(findings) + extraRedactions,
		LockedBlocksKept:  inlineLocks + lockedNotes,
		PrivateNotesKept:  privNotes,
		SanitizedMarkdown: cleanMD,
		TruthNote:         receipt.TruthNote,
	}
	if out.Title == "" || out.Title == "Untitled Note" {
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

	// Build "🟢 What is shared" preview list.
	out.Shared = append(out.Shared, SharePreviewItem{
		Kind:  "title",
		Label: out.Title,
	})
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
		out.Shared = append(out.Shared, SharePreviewItem{
			Kind:  "outcome",
			Label: "Verified outcome: " + sum,
		})
	}
	if signerPub != "" && len(signerPub) >= 16 {
		out.Shared = append(out.Shared, SharePreviewItem{
			Kind:  "provenance",
			Label: "Cryptographic signature & timestamp (" + signerPub[:16] + "…)",
		})
	}

	// Build "🔒 What stays private" preview list.
	for _, f := range findings {
		action := "scrubbed -> " + f.Placeholder
		if req.HarvestSecrets && !req.DryRun {
			action = "moved to encrypted Secret Door " + f.URI
		}
		out.KeptPrivate = append(out.KeptPrivate, SharePreviewItem{
			Kind:   "secret_redacted",
			Label:  fmt.Sprintf("%s (%s) — %s", f.DoorName, f.Kind, action),
			Detail: f.Path,
		})
	}
	if extraRedactions > 0 {
		out.KeptPrivate = append(out.KeptPrivate, SharePreviewItem{
			Kind:  "secret_redacted",
			Label: fmt.Sprintf("%d inline credential/token pattern(s) scrubbed from text", extraRedactions),
		})
	}
	if out.LockedBlocksKept > 0 {
		out.KeptPrivate = append(out.KeptPrivate, SharePreviewItem{
			Kind:  "locked_callout",
			Label: fmt.Sprintf("%d locked (> [!LOCK]) note/block(s) kept encrypted on this device (hash-only proof)", out.LockedBlocksKept),
		})
	}
	if privNotes > 0 {
		out.KeptPrivate = append(out.KeptPrivate, SharePreviewItem{
			Kind:  "private_note_withheld",
			Label: fmt.Sprintf("%d other private workspace note(s) in %q excluded from shared card", privNotes, space),
		})
	}
	if pathSanitized {
		out.KeptPrivate = append(out.KeptPrivate, SharePreviewItem{
			Kind:  "path_sanitized",
			Label: "Local machine home-directory paths stripped to clean workspace paths",
		})
	}
	if len(out.KeptPrivate) == 0 {
		out.KeptPrivate = append(out.KeptPrivate, SharePreviewItem{
			Kind:  "clean",
			Label: "No secrets or private paths detected; raw wallet keys never leave this device",
		})
	}

	if req.DryRun {
		return out, nil
	}

	// Mint a clean, self-contained signed Proof Card archive containing ONLY the approved, scrubbed item
	// (or export the whole Space with L25/L80 redacted stubs when WholeSpace is true).
	exportSpace := space
	exportBranch := strings.TrimSpace(req.Branch)
	if exportBranch == "" {
		exportBranch = "main"
	}
	if !req.WholeSpace {
		digest := sha256.Sum256([]byte(space + "\x00" + cleanMD))
		exportSpace = "proof-" + hex.EncodeToString(digest[:5])
		exportBranch = "main"
		rem, rErr := a.Remember(ctx, "share", memengine.RememberInput{
			Shard:         exportSpace,
			Branch:        exportBranch,
			Path:          "proof-card.md",
			Text:          cleanMD,
			Class:         "proof_card",
			Public:        true,
			Level:         0,
			CommitMessage: "Publish verifiable Proof Card: " + out.Title,
			AutoAnchor:    req.AutoAnchor,
		})
		if rErr != nil {
			return nil, rErr
		}
		out.ProofSpace = exportSpace
		out.SharedSeq = rem.Seq
		out.AnchorTxID = rem.AnchorTxID
		out.Anchored = rem.AnchorTxID != ""
		if out.ReceiptToken == "" {
			out.ReceiptToken = a.mintPromotedWorkReceipt(ctx, exportSpace, rem.Seq, cleanMD)
		}
		if cap != nil {
			_, _ = a.appendShareTrajectoryTraces(ctx, exportSpace, cap, req.CWD)
		}
	}

	zipBytes, expRes, err := a.ExportSpaceArchive(ctx, exportSpace, exportBranch, "share", false)
	if err != nil {
		return nil, err
	}
	out.ArchiveBytes = zipBytes
	out.ArchiveSizeBytes = len(zipBytes)
	if expRes != nil && expRes.AnchorCount > 0 {
		out.Anchored = true
	}

	portal := strings.TrimSpace(req.VerifyPortalURL)
	if portal == "" {
		portal = receipt.DefaultVerifyPortalURL
	}
	if link, lErr := receipt.EncodeProofCardArchiveURL(portal, zipBytes); lErr == nil {
		out.ProofCardURL = link
	}
	return out, nil
}

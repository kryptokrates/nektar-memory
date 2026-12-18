package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"path/filepath"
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

var reLockCalloutBlock = regexp.MustCompile(`(?ms)^[ \t]*>\s*\[!(?:LOCK|ONLY-ME)\][^\n]*\n(?:[ \t]*>[^\n]*\n?)*`)

func stripLockedCalloutsForShare(md string) (cleaned string, count int) {
	norm := strings.ReplaceAll(md, "\r\n", "\n")
	cleaned = reLockCalloutBlock.ReplaceAllStringFunc(norm, func(match string) string {
		count++
		sum := sha256.Sum256([]byte(strings.TrimSpace(match)))
		return fmt.Sprintf("> [!LOCKED] Private block kept on author's device (sha256:%s)\n", hex.EncodeToString(sum[:8]))
	})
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
// zero-upload offline Proof Card link (`https://nektar.run/verify#archive=...`).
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
		out.Goal = extract.SanitizeHomePaths(cap.PromptGoal, req.CWD)
		out.Outcome = extract.SanitizeHomePaths(cap.OutcomeSummary, req.CWD)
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

// RenderStandaloneProofCardHTML renders a self-contained, account-free HTML Proof Card (DE/EN toggleable)
// that anyone can open locally in any browser or click through to re-verify cryptographically via WASM.
func RenderStandaloneProofCardHTML(res *ShareResult) []byte {
	if res == nil {
		return nil
	}
	ts := time.Unix(res.TimestampUnix, 0).UTC().Format("2006-01-02 15:04 UTC")
	anchorLabelEN := "Signed & sealed locally (ready for 20s automatic timestamp)"
	anchorLabelDE := "Lokal signiert & versiegelt (bereit für automatischen 20s-Zeitstempel)"
	if res.Anchored {
		anchorLabelEN = "Anchored & immutable (" + ts + ")"
		anchorLabelDE = "Verankert & unveränderbar (" + ts + ")"
	}
	signerShort := res.SignerPub
	if len(signerShort) > 20 {
		signerShort = signerShort[:12] + "…" + signerShort[len(signerShort)-6:]
	}

	var stepsHTML strings.Builder
	for _, s := range res.ResearchSteps {
		fmt.Fprintf(&stepsHTML, `<span class="pill">🔎 %s</span>`, html.EscapeString(s))
	}
	for _, f := range res.FilesModified {
		fmt.Fprintf(&stepsHTML, `<span class="pill edit">✏️ %s</span>`, html.EscapeString(f))
	}
	for _, v := range res.VerificationRuns {
		fmt.Fprintf(&stepsHTML, `<span class="pill ok">✓ %s</span>`, html.EscapeString(v))
	}

	var privHTML strings.Builder
	for _, p := range res.KeptPrivate {
		fmt.Fprintf(&privHTML, `<li>🔒 %s</li>`, html.EscapeString(p.Label))
	}

	verifyBtn := ""
	adoptCmd := "nektar-memory adopt <proof-card-link>"
	if res.ProofCardURL != "" {
		adoptCmd = fmt.Sprintf("nektar-memory adopt %q", res.ProofCardURL)
		verifyBtn = fmt.Sprintf(`<a class="btn" href="%s" target="_blank" rel="noopener" data-en="View Proof ↗" data-de="Nachweis ansehen ↗">Nachweis ansehen ↗</a>`,
			html.EscapeString(res.ProofCardURL))
	}
	adoptBtn := fmt.Sprintf(`<button class="btn-sec" type="button" id="adopt-btn" data-cmd="%s" data-en="+ Adopt as Memory" data-de="+ Als Erinnerung übernehmen">+ Als Erinnerung übernehmen</button>`,
		html.EscapeString(adoptCmd))

	page := fmt.Sprintf(`<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Proof Card · %s</title>
<style>
  :root{--bg:#141210;--card:#1d1a17;--line:#332d27;--ink:#f6f2ec;--mut:#a89f93;--ok:#3ecf8e;--ok-bg:rgba(62,207,142,.11);--amber:#f5a524;}
  *{box-sizing:border-box} body{margin:0;padding:32px 16px;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,sans-serif;display:flex;justify-content:center}
  .card{width:100%%;max-width:680px;background:var(--card);border:1px solid var(--line);border-radius:16px;padding:24px;box-shadow:0 20px 50px rgba(0,0,0,.45)}
  .top{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:16px}
  .badge{display:inline-flex;align-items:center;gap:8px;padding:5px 12px;border-radius:999px;background:var(--ok-bg);color:var(--ok);font-weight:600;font-size:13px;border:1px solid rgba(62,207,142,.3)}
  .lang-btn{background:transparent;color:var(--mut);border:1px solid var(--line);border-radius:8px;padding:4px 10px;cursor:pointer;font-size:12.5px}
  h1{font-size:1.35rem;line-height:1.3;margin:0 0 16px;letter-spacing:-.02em}
  .grid{display:grid;gap:12px;margin-bottom:16px}
  .box{padding:13px 15px;border:1px solid var(--line);border-radius:11px;background:rgba(255,255,255,.02)}
  .lbl{font-size:11.5px;text-transform:uppercase;letter-spacing:.06em;color:var(--mut);margin-bottom:6px;font-weight:600}
  .pills{display:flex;flex-wrap:wrap;gap:6px}
  .pill{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;padding:3px 8px;border-radius:6px;background:rgba(255,255,255,.05);border:1px solid var(--line)}
  .pill.ok{color:var(--ok);border-color:rgba(62,207,142,.35)} .pill.edit{color:var(--amber)}
  pre{white-space:pre-wrap;word-break:break-word;font:13px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace;margin:0;color:#e6dfd6}
  ul{margin:0;padding-left:18px;color:var(--mut);font-size:13.5px}
  .actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:18px;align-items:center}
  .btn{display:inline-flex;align-items:center;padding:10px 16px;border-radius:10px;background:var(--amber);color:#161312;font-weight:600;text-decoration:none;font-size:14px;border:0;cursor:pointer}
  .btn-sec{display:inline-flex;align-items:center;padding:10px 16px;border-radius:10px;background:rgba(62,207,142,.12);color:var(--ok);font-weight:600;font-size:14px;border:1px solid rgba(62,207,142,.38);cursor:pointer}
  .foot{margin-top:16px;padding-top:12px;border-top:1px solid var(--line);font-size:12px;color:var(--mut);display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px}
</style>
</head>
<body>
<article class="card">
  <div class="top">
    <span class="badge">● <span data-en="Verified Agent Work · Proof Card" data-de="Überprüfte Agentenarbeit · Proof Card">Überprüfte Agentenarbeit · Proof Card</span></span>
    <button class="lang-btn" id="lang-toggle" type="button">DE / EN</button>
  </div>
  <h1>%s</h1>
  <div class="grid">
    <div class="box">
      <div class="lbl" data-en="What was done &amp; sources" data-de="Was wurde getan &amp; Quellen">Was wurde getan &amp; Quellen</div>
      <div class="pills">%s</div>
      <pre style="margin-top:8px">%s</pre>
    </div>
    <div class="box">
      <div class="lbl" data-en="Protected &amp; kept private on author's device" data-de="Geschützt &amp; lokal privat geblieben">Geschützt &amp; lokal privat geblieben</div>
      <ul>%s</ul>
    </div>
    <div class="box">
      <div class="lbl" data-en="When sealed &amp; signer" data-de="Wann verankert &amp; Signatur">Wann verankert &amp; Signatur</div>
      <div data-en="%s" data-de="%s">%s</div>
      <div style="font-family:monospace;font-size:12px;color:var(--mut);margin-top:4px">Signer: %s · %s</div>
    </div>
  </div>
  <div class="actions">%s%s</div>
  <pre id="adopt-box" hidden style="margin-top:12px;padding:12px;border:1px solid rgba(62,207,142,.35);border-radius:10px;background:#141210"></pre>
  <div class="foot">
    <span data-en="Proves this record was saved and not altered since its timestamp — not objective external truth." data-de="Beweist: zum Zeitstempel genau so aufgezeichnet und unverändert — nicht objektive Wahrheit in der Außenwelt.">Beweist: zum Zeitstempel genau so aufgezeichnet und unverändert — nicht objektive Wahrheit in der Außenwelt.</span>
    <span>nektar</span>
  </div>
</article>
<script>
  (function(){
    var lang = /^de\b/i.test(navigator.language || '') ? 'de' : 'en';
    function apply(){
      document.documentElement.lang = lang;
      document.querySelectorAll('[data-en]').forEach(function(el){
        el.textContent = el.getAttribute('data-' + lang);
      });
    }
    document.getElementById('lang-toggle').addEventListener('click', function(){
      lang = lang === 'de' ? 'en' : 'de';
      apply();
    });
    var ab = document.getElementById('adopt-btn');
    var abox = document.getElementById('adopt-box');
    if (ab && abox) {
      ab.addEventListener('click', function(){
        var cmd = ab.getAttribute('data-cmd') || '';
        abox.hidden = !abox.hidden;
        abox.textContent = (lang === 'de' ? '# Direkt in dein Agenten-Gedächtnis übernehmen:\n' : '# Adopt directly into your agent memory:\n') + cmd;
        if (navigator.clipboard) navigator.clipboard.writeText(cmd).catch(function(){});
      });
    }
    apply();
  })();
</script>
</body>
</html>`,
		html.EscapeString(res.Title),
		html.EscapeString(res.Title),
		stepsHTML.String(),
		html.EscapeString(strings.TrimSpace(res.SanitizedMarkdown)),
		privHTML.String(),
		html.EscapeString(anchorLabelEN),
		html.EscapeString(anchorLabelDE),
		html.EscapeString(anchorLabelDE),
		html.EscapeString(signerShort),
		html.EscapeString(ts),
		verifyBtn,
		adoptBtn,
	)
	return []byte(page)
}

func maskPreviewFilename(title string) string {
	low := strings.ToLower(strings.TrimSpace(title))
	var b strings.Builder
	lastDash := false
	for _, r := range low {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
		if b.Len() >= 36 {
			break
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		return "agent-work"
	}
	return filepath.Base(s)
}

// DefaultProofCardFilename returns a clean `<slug>.proof.html` filename for a ShareResult.
func DefaultProofCardFilename(res *ShareResult) string {
	if res == nil {
		return "agent-work.proof.html"
	}
	return maskPreviewFilename(res.Title) + ".proof.html"
}

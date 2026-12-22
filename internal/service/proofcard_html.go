package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/spacesync"
)

var reEmbeddedArchiveScript = regexp.MustCompile(`(?s)<script[^>]*id=["']nektar-archive["'][^>]*>\s*([A-Za-z0-9+/=\r\n\t ]+?)\s*</script>`)

// ExtractProofCardArchiveBytes extracts the embedded signed `.zip` archive from a standalone `.proof.html` card.
func ExtractProofCardArchiveBytes(raw []byte) ([]byte, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	m := reEmbeddedArchiveScript.FindSubmatch(raw)
	if len(m) < 2 {
		return nil, false
	}
	cleanB64 := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, string(m[1]))
	if cleanB64 == "" {
		return nil, false
	}
	decoded, err := base64.StdEncoding.DecodeString(cleanB64)
	if err != nil || len(decoded) < 4 || !bytes.HasPrefix(decoded, []byte("PK\x03\x04")) {
		return nil, false
	}
	return decoded, true
}

// FormatProofCardMarkdownSummary formats a concise, copy-ready 5-line Markdown card for GitHub PRs, Slack, or Linear.
func FormatProofCardMarkdownSummary(res *ShareResult, cardFile string) string {
	if res == nil {
		return ""
	}
	fileRef := strings.TrimSpace(cardFile)
	if fileRef == "" {
		fileRef = DefaultProofCardFilename(res)
	}
	ts := time.Unix(res.TimestampUnix, 0).UTC().Format("2006-01-02 15:04 UTC")
	signerShort := res.SignerPub
	if len(signerShort) > 16 {
		signerShort = signerShort[:10] + "…" + signerShort[len(signerShort)-6:]
	}
	var evParts []string
	for _, f := range res.FilesModified {
		evParts = append(evParts, "`"+f+"`")
		if len(evParts) >= 3 {
			break
		}
	}
	for _, v := range res.VerificationRuns {
		if !strings.HasSuffix(strings.ToLower(strings.TrimSpace(v)), "(fail)") {
			evParts = append(evParts, "`"+v+"`")
			break
		}
	}
	if len(evParts) == 0 && len(res.ResearchSteps) > 0 {
		evParts = append(evParts, fmt.Sprintf("%d source(s) checked", len(res.ResearchSteps)))
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "**Verified Agent Work: %s**\n", res.Title)
	if len(evParts) > 0 {
		fmt.Fprintf(&sb, "- **Evidence:** %s\n", strings.Join(evParts, " · "))
	}
	fmt.Fprintf(&sb, "- **Protected locally:** %d secret(s) scrubbed · %d locked block(s) kept on device\n",
		res.SecretsScrubbed, res.LockedBlocksKept)
	if signerShort != "" {
		fmt.Fprintf(&sb, "- **Sealed:** `%s` · %s\n", signerShort, ts)
	}
	fmt.Fprintf(&sb, "- **Verify / Adopt offline:** `nektar adopt %q`\n", filepath.Base(fileRef))
	return strings.TrimSpace(sb.String())
}

func renderProofTimelineSVG(res *ShareResult, passedCount int) string {
	srcSub := fmt.Sprintf("%d checked", len(res.ResearchSteps))
	deadCount := len(res.DiscardedAttempts)
	deadSub := "0 dead-ends"
	deadStroke := "rgba(246,241,231,.2)"
	deadTextFill := "#a3998d"
	deadDash := ""
	if deadCount > 0 {
		deadSub = fmt.Sprintf("%d isolated", deadCount)
		deadStroke = "rgba(247,153,27,.45)"
		deadTextFill = "#f7991b"
		deadDash = ` stroke-dasharray="3 3"`
	}
	editSub := fmt.Sprintf("%d modified", len(res.FilesModified))
	verSub := "recorded"
	if passedCount > 0 {
		verSub = fmt.Sprintf("%d passed", passedCount)
	}
	sealSub := "local signature"
	if res.Anchored {
		sealSub = "anchored"
	}

	return fmt.Sprintf(`<svg class="flow-svg" viewBox="0 0 700 84" width="100%%" role="img" aria-label="Verified execution pipeline">
  <line x1="80" y1="34" x2="208" y2="34" stroke="rgba(246,241,231,.16)" stroke-width="1"/>
  <line x1="224" y1="34" x2="342" y2="34" stroke="rgba(246,241,231,.16)" stroke-width="1"%s/>
  <line x1="358" y1="34" x2="476" y2="34" stroke="rgba(246,241,231,.16)" stroke-width="1"/>
  <line x1="492" y1="34" x2="612" y2="34" stroke="rgba(74,222,128,.38)" stroke-width="1" id="svg-seal-rail"/>

  <g transform="translate(72,34)">
    <circle r="8" fill="#110e0d" stroke="rgba(246,241,231,.32)" stroke-width="1.25"/>
    <circle r="2.5" fill="#d8cfc2"/>
    <text y="24" text-anchor="middle" class="svg-k" data-en="Inspect" data-de="Prüfung">Prüfung</text>
    <text y="40" text-anchor="middle" class="svg-v">%s</text>
  </g>

  <g transform="translate(216,34)">
    <circle r="8" fill="#110e0d" stroke="%s" stroke-width="1.25"%s/>
    <line x1="-3" y1="-3" x2="3" y2="3" stroke="%s" stroke-width="1.2"/>
    <text y="24" text-anchor="middle" class="svg-k" data-en="Quarantine" data-de="Isoliert">Isoliert</text>
    <text y="40" text-anchor="middle" class="svg-v" fill="%s">%s</text>
  </g>

  <g transform="translate(350,34)">
    <circle r="8" fill="#110e0d" stroke="rgba(247,153,27,.6)" stroke-width="1.25"/>
    <circle r="2.5" fill="#f7991b"/>
    <text y="24" text-anchor="middle" class="svg-k" data-en="Modify" data-de="Änderung">Änderung</text>
    <text y="40" text-anchor="middle" class="svg-v">%s</text>
  </g>

  <g transform="translate(484,34)">
    <circle r="8" fill="rgba(74,222,128,.12)" stroke="#4ade80" stroke-width="1.25"/>
    <path d="M-3.2 0.2 L-0.8 2.6 L3.5 -2.4" fill="none" stroke="#4ade80" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>
    <text y="24" text-anchor="middle" class="svg-k" data-en="Verify" data-de="Testlauf">Testlauf</text>
    <text y="40" text-anchor="middle" class="svg-v" fill="#4ade80">%s</text>
  </g>

  <g transform="translate(620,34)">
    <circle r="9" fill="rgba(247,153,27,.13)" stroke="#f7991b" stroke-width="1.35" id="svg-seal-ring"/>
    <circle r="3" fill="#f7991b" id="svg-seal-dot"/>
    <text y="24" text-anchor="middle" class="svg-k" data-en="Seal" data-de="Siegel">Siegel</text>
    <text y="40" text-anchor="middle" class="svg-v" id="svg-seal-lbl">%s</text>
  </g>
</svg>`,
		deadDash,
		html.EscapeString(srcSub),
		deadStroke, deadDash, deadTextFill, deadTextFill, html.EscapeString(deadSub),
		html.EscapeString(editSub),
		html.EscapeString(verSub),
		html.EscapeString(sealSub),
	)
}

// RenderStandaloneProofCardHTML renders a self-contained, zero-server Espresso & Honey editorial HTML Proof Card
// (DE/EN toggleable) with a 4px-grid SVG execution timeline, hairline ledger rows, embedded signed `.zip` archive,
// live Web Crypto SHA-256 integrity & 1-char tamper simulation, 1-click PR/Slack copy, and `nektar adopt`.
func RenderStandaloneProofCardHTML(res *ShareResult) []byte {
	if res == nil {
		return nil
	}
	ts := time.Unix(res.TimestampUnix, 0).UTC().Format("2006-01-02 15:04 UTC")
	recordedUnix := res.RecordedUnix
	if recordedUnix == 0 {
		recordedUnix = res.TimestampUnix
	}
	recordedTS := time.Unix(recordedUnix, 0).UTC().Format("2006-01-02 15:04 UTC")
	observedEN := "unknown"
	observedDE := "unbekannt"
	if res.ObservedUnix > 0 {
		obsTS := time.Unix(res.ObservedUnix, 0).UTC().Format("2006-01-02 15:04 UTC")
		observedEN = obsTS
		observedDE = obsTS
	}
	confirmedEN := "pending"
	confirmedDE := "ausstehend"
	if res.ConfirmedUnix > 0 {
		confTS := time.Unix(res.ConfirmedUnix, 0).UTC().Format("2006-01-02 15:04 UTC")
		confirmedEN = confTS
		confirmedDE = confTS
	} else if res.Anchored {
		confirmedEN = "anchored"
		confirmedDE = "verankert"
	}
	tsRowEN := fmt.Sprintf("Observed: %s · Recorded: %s · Confirmed: %s", observedEN, recordedTS, confirmedEN)
	tsRowDE := fmt.Sprintf("Beobachtet: %s · Erfasst: %s · Bestätigt: %s", observedDE, recordedTS, confirmedDE)
	anchorLabelEN := "Signed locally (ready for background timestamp)"
	anchorLabelDE := "Lokal signiert (bereit für Hintergrund-Zeitstempel)"
	if res.Anchored {
		anchorLabelEN = "Anchored & immutable (" + ts + ")"
		anchorLabelDE = "Verankert & unveränderbar (" + ts + ")"
	}
	signerShort := res.SignerPub
	if len(signerShort) > 20 {
		signerShort = signerShort[:12] + "…" + signerShort[len(signerShort)-6:]
	}
	if signerShort == "" {
		signerShort = "local-key"
	}

	cleanMD := strings.TrimSpace(res.SanitizedMarkdown)
	mdSum := sha256.Sum256([]byte(cleanMD))
	mdHashHex := hex.EncodeToString(mdSum[:])

	archiveB64 := ""
	archiveHashHex := ""
	if len(res.ArchiveBytes) > 0 {
		archiveB64 = base64.StdEncoding.EncodeToString(res.ArchiveBytes)
		aSum := sha256.Sum256(res.ArchiveBytes)
		archiveHashHex = hex.EncodeToString(aSum[:])
	}

	defaultFile := DefaultProofCardFilename(res)
	zipFile := strings.TrimSuffix(defaultFile, ".proof.html") + ".zip"
	adoptCmd := fmt.Sprintf("nektar adopt %q", defaultFile)
	verifyCmd := fmt.Sprintf("nektar verify %q", defaultFile)
	prMarkdown := FormatProofCardMarkdownSummary(res, defaultFile)

	var evidenceLines []string
	if len(res.FilesModified) > 0 {
		evidenceLines = append(evidenceLines, "Modified: "+strings.Join(res.FilesModified, ", "))
	}
	var passedChecks []string
	for _, v := range res.VerificationRuns {
		if !strings.HasSuffix(strings.ToLower(strings.TrimSpace(v)), "(fail)") {
			passedChecks = append(passedChecks, v)
		}
	}
	if len(passedChecks) > 0 {
		evidenceLines = append(evidenceLines, "Checks: "+strings.Join(passedChecks, " · "))
	}
	evidenceSummary := strings.Join(evidenceLines, "  |  ")

	var privHTML strings.Builder
	for _, p := range res.KeptPrivate {
		fmt.Fprintf(&privHTML, `<li>%s</li>`, html.EscapeString(p.Label))
	}
	for _, d := range res.DiscardedAttempts {
		fmt.Fprintf(&privHTML, `<li class="dead-li">Quarantined dead-end: %s</li>`, html.EscapeString(d))
	}

	whatDone := strings.TrimSpace(res.Outcome)
	if whatDone == "" {
		whatDone = strings.TrimSpace(res.Goal)
	}
	if whatDone == "" {
		whatDone = res.Title
	}
	if firstLine, _, ok := strings.Cut(whatDone, "\n"); ok {
		whatDone = strings.TrimSpace(firstLine)
	}
	if len(whatDone) > 140 {
		whatDone = whatDone[:137] + "…"
	}

	sourcesDE := fmt.Sprintf("%d Quelle(n) geprüft · %d Datei(en) geändert", len(res.ResearchSteps), len(res.FilesModified))
	sourcesEN := fmt.Sprintf("%d source(s) checked · %d file(s) modified", len(res.ResearchSteps), len(res.FilesModified))
	if len(res.FilesModified) > 0 {
		shownFiles := res.FilesModified
		if len(shownFiles) > 2 {
			shownFiles = shownFiles[:2]
		}
		sourcesDE += " (" + strings.Join(shownFiles, ", ") + ")"
		sourcesEN += " (" + strings.Join(shownFiles, ", ") + ")"
	}

	resultDE := "Verifizierte Lösung gespeichert & sofort wiederverwendbar"
	resultEN := "Verified solution saved & ready for instant reuse"
	if len(passedChecks) > 0 {
		resultDE = "✓ " + passedChecks[0]
		resultEN = "✓ " + passedChecks[0]
		if res.SavedStepsEst > 0 {
			resultDE += fmt.Sprintf(" (~%d Suchschritte gespart)", res.SavedStepsEst)
			resultEN += fmt.Sprintf(" (~%d steps saved on reuse)", res.SavedStepsEst)
		}
	}

	timelineSVG := renderProofTimelineSVG(res, len(passedChecks))
	return spacesync.RenderProofCardDocument(spacesync.ProofCardTemplateInput{
		Title:           res.Title,
		TimelineSVG:     timelineSVG,
		WhatDone:        whatDone,
		SourcesEN:       sourcesEN,
		SourcesDE:       sourcesDE,
		ResultEN:        resultEN,
		ResultDE:        resultDE,
		TimestampRowEN:  tsRowEN,
		TimestampRowDE:  tsRowDE,
		EvidenceSummary: evidenceSummary,
		CleanMD:         cleanMD,
		PrivateListHTML: privHTML.String(),
		AnchorLabelEN:   anchorLabelEN,
		AnchorLabelDE:   anchorLabelDE,
		SignerShort:     signerShort,
		TimestampLabel:  ts,
		VerifyCmd:       verifyCmd,
		ArchiveB64:      archiveB64,
		MDHashHex:       mdHashHex,
		ArchiveHashHex:  archiveHashHex,
		ZipFile:         zipFile,
		AdoptCmd:        adoptCmd,
		PRMarkdown:      prMarkdown,
	})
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

// ResolveLatestAutoProofCardPath returns an existing auto-generated `latest.proof.html` path
// for cwd (checking `<gitRoot>/.git/nektar/latest.proof.html` first, then `<dataDir>/proofs/latest.proof.html`).
func ResolveLatestAutoProofCardPath(cwd, dataDir string) string {
	if strings.TrimSpace(cwd) != "" {
		if root := memengine.FindProjectRoot(cwd); root != "" {
			cand := filepath.Join(root, ".git", "nektar", "latest.proof.html")
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				return cand
			}
		}
	}
	if strings.TrimSpace(dataDir) != "" {
		cand := filepath.Join(dataDir, "proofs", "latest.proof.html")
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	return ""
}

// WriteLatestAutoProofCard automatically generates a secret-scrubbed `.proof.html` Proof Card
// whenever an agent work session passes the quality gate, writing it inside `.git/nektar/latest.proof.html`
// (so `git status` stays 100% clean) and `<dataDir>/proofs/latest.proof.html` for 1-click viewing.
func (a *App) WriteLatestAutoProofCard(ctx context.Context, space, sessionID, cwd string) string {
	if a == nil || strings.TrimSpace(sessionID) == "" {
		return ""
	}
	res, err := a.Share(ctx, ShareRequest{
		Space:          space,
		SessionID:      sessionID,
		CWD:            cwd,
		HarvestSecrets: true,
	})
	if err != nil || res == nil {
		return ""
	}
	cardHTML := RenderStandaloneProofCardHTML(res)
	if len(cardHTML) == 0 {
		return ""
	}
	var primaryPath string
	if strings.TrimSpace(cwd) != "" {
		if root := memengine.FindProjectRoot(cwd); root != "" {
			gitDir := filepath.Join(root, ".git")
			if st, gErr := os.Stat(gitDir); gErr == nil && st.IsDir() {
				dir := filepath.Join(gitDir, "nektar")
				if os.MkdirAll(dir, 0o700) == nil {
					dst := filepath.Join(dir, "latest.proof.html")
					if os.WriteFile(dst, cardHTML, 0o600) == nil {
						primaryPath = dst
					}
				}
			}
		}
	}
	if strings.TrimSpace(a.DataDir) != "" {
		dir := filepath.Join(a.DataDir, "proofs")
		if os.MkdirAll(dir, 0o700) == nil {
			dst := filepath.Join(dir, "latest.proof.html")
			if os.WriteFile(dst, cardHTML, 0o600) == nil && primaryPath == "" {
				primaryPath = dst
			}
		}
	}
	return primaryPath
}

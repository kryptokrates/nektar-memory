package service

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/kryptokrates/nektar-core/archive"
	"github.com/kryptokrates/nektar-core/receipt"
)

const (
	// PRProofMarkerStart delimits the start of an idempotent Nektar Verified Agent Work block in a GitHub PR body.
	PRProofMarkerStart = "<!-- nektar-verified-work:start -->"
	// PRProofMarkerEnd delimits the end of an idempotent Nektar Verified Agent Work block in a GitHub PR body.
	PRProofMarkerEnd = "<!-- nektar-verified-work:end -->"
	// MaxEmbeddedPRArchiveBytes bounds inline base64url `.zip` archives so GitHub's 65,535-char PR body limit is respected.
	MaxEmbeddedPRArchiveBytes = 44 * 1024
)

var (
	rePRProofArchiveComment = regexp.MustCompile(`<!--\s*nektar-proof-archive:([A-Za-z0-9_-]+)\s*-->`)
	rePRVisibleHashComment  = regexp.MustCompile(`<!--\s*nektar-pr-visible-sha256:([0-9a-fA-F]{64})\s*-->`)
	rePRArchiveSHA256Line   = regexp.MustCompile("Archive SHA-256:\\*\\*\\s*`([0-9a-fA-F]{64})`")
)

// PRProofResult holds a secret-scrubbed, cryptographically signed GitHub PR Verified Work Card block.
type PRProofResult struct {
	OK               bool   `json:"ok"`
	Title            string `json:"title"`
	SourceSpace      string `json:"sourceSpace"`
	SessionID        string `json:"sessionId,omitempty"`
	SignerPub        string `json:"signerPub,omitempty"`
	ReceiptToken     string `json:"receiptToken,omitempty"`
	VisibleSHA256    string `json:"visibleSha256"`
	ArchiveSHA256    string `json:"archiveSha256,omitempty"`
	ArchiveEmbedded  bool   `json:"archiveEmbedded"`
	SecretsScrubbed  int    `json:"secretsScrubbed"`
	LockedBlocksKept int    `json:"lockedBlocksKept"`
	MarkdownBlock    string `json:"markdownBlock"`
	TruthNote        string `json:"truthNote"`
}

func sanitizeMarkdownTableCell(s string) string {
	clean := strings.Join(strings.Fields(strings.ReplaceAll(s, "|", "\\|")), " ")
	if clean == "" {
		return "—"
	}
	return clean
}

func formatPRVisibleSummaryMarkdown(preview *ShareResult) string {
	title := strings.TrimSpace(preview.Title)
	title = strings.TrimPrefix(title, "Verified Agent Work — ")
	title = strings.TrimPrefix(title, "Coding Session — ")
	if len(title) > 88 {
		title = title[:85] + "..."
	}
	if title == "" {
		title = "Agent Session"
	}

	// Row 1: Checks Run
	var checks []string
	for _, v := range preview.VerificationRuns {
		t := strings.TrimSpace(v)
		if t != "" && !strings.HasSuffix(strings.ToLower(t), "(fail)") {
			checks = append(checks, "`"+t+"`")
		}
		if len(checks) >= 3 {
			break
		}
	}
	checksCell := strings.Join(checks, " · ")
	if checksCell == "" {
		if strings.TrimSpace(preview.Outcome) != "" {
			out := preview.Outcome
			if len(out) > 96 {
				out = out[:93] + "..."
			}
			checksCell = out
		} else {
			checksCell = "Captured local work summary"
		}
	}

	// Row 2: Files & Sources
	var fileItems []string
	for _, f := range preview.FilesModified {
		fileItems = append(fileItems, "`"+strings.TrimSpace(f)+"`")
		if len(fileItems) >= 4 {
			break
		}
	}
	if len(preview.FilesModified) > 4 {
		fileItems = append(fileItems, fmt.Sprintf("+%d more", len(preview.FilesModified)-4))
	}
	if len(preview.ResearchSteps) > 0 {
		fileItems = append(fileItems, fmt.Sprintf("%d source(s) checked", len(preview.ResearchSteps)))
	}
	filesCell := strings.Join(fileItems, " · ")
	if filesCell == "" {
		filesCell = fmt.Sprintf("Space `%s`", preview.SourceSpace)
	}

	// Row 3: Dead-Ends Filtered & Reuse Value
	var deadParts []string
	if n := len(preview.DiscardedAttempts); n > 0 {
		deadParts = append(deadParts, fmt.Sprintf("%d failed dead-end(s) isolated from memory", n))
	} else {
		deadParts = append(deadParts, "0 failed dead-ends")
	}
	if preview.SavedStepsEst > 0 {
		deadParts = append(deadParts, fmt.Sprintf("saves ~%d redundant steps on reuse", preview.SavedStepsEst))
	}
	deadCell := strings.Join(deadParts, " · ")

	// Row 4: Local Privacy & Cryptographic Seal
	signerShort := strings.TrimSpace(preview.SignerPub)
	if len(signerShort) > 18 {
		signerShort = signerShort[:10] + "…" + signerShort[len(signerShort)-6:]
	}
	if signerShort == "" {
		signerShort = "local-device-key"
	}
	privacyCell := fmt.Sprintf("0 secrets exposed (%d scrubbed · %d `[!LOCK]` kept local) · sealed trace (local_signed) · key `%s`",
		preview.SecretsScrubbed, preview.LockedBlocksKept, signerShort)

	var sb strings.Builder
	fmt.Fprintf(&sb, "### Verified Agent Work: %s\n\n", sanitizeMarkdownTableCell(title))
	sb.WriteString("| Signal | Verified Evidence |\n")
	sb.WriteString("| :--- | :--- |\n")
	fmt.Fprintf(&sb, "| **Checks & Outcome** | %s |\n", sanitizeMarkdownTableCell(checksCell))
	fmt.Fprintf(&sb, "| **Files & Sources** | %s |\n", sanitizeMarkdownTableCell(filesCell))
	fmt.Fprintf(&sb, "| **Anti-Poisoning** | %s |\n", sanitizeMarkdownTableCell(deadCell))
	fmt.Fprintf(&sb, "| **Privacy & Seal** | %s |", sanitizeMarkdownTableCell(privacyCell))
	return sb.String()
}

func computeCanonicalVisiblePRHash(visibleMD string) string {
	norm := strings.ReplaceAll(strings.TrimSpace(visibleMD), "\r\n", "\n")
	var lines []string
	for line := range strings.SplitSeq(norm, "\n") {
		lines = append(lines, strings.TrimSpace(line))
	}
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

func extractVisibleSectionFromPRBlock(blockBody string) string {
	inner := strings.TrimSpace(blockBody)
	inner = strings.TrimPrefix(inner, PRProofMarkerStart)
	inner = strings.TrimSuffix(inner, PRProofMarkerEnd)
	inner = strings.TrimSpace(inner)
	if idx := strings.Index(inner, "<details>"); idx >= 0 {
		inner = inner[:idx]
	}
	return strings.TrimSpace(inner)
}

// BuildGitHubPRProofBlock scrubs secrets via Share, binds the visible 4-row Markdown summary table
// into the secp256k1-signed Open Memory Archive, and formats an idempotent GitHub PR Proof block.
func (a *App) BuildGitHubPRProofBlock(ctx context.Context, req ShareRequest) (*PRProofResult, error) {
	if a == nil || a.Engine == nil {
		return nil, errors.New("pr proof: memory app unavailable")
	}
	dryReq := req
	dryReq.DryRun = true
	preview, err := a.Share(ctx, dryReq)
	if err != nil {
		return nil, err
	}

	visibleMD := formatPRVisibleSummaryMarkdown(preview)
	visHashHex := computeCanonicalVisiblePRHash(visibleMD)

	signedReq := req
	signedReq.DryRun = false
	signedReq.Title = preview.Title
	signedReq.Space = preview.SourceSpace
	if preview.SessionID != "" && signedReq.SessionID == "" {
		signedReq.SessionID = preview.SessionID
	}
	signedReq.Text = strings.TrimSpace(preview.SanitizedMarkdown) +
		"\n\n<!-- nektar-pr-visible-sha256:" + visHashHex + " -->\n"

	full, err := a.Share(ctx, signedReq)
	if err != nil {
		return nil, err
	}

	var archiveHashHex string
	archiveEmbedded := false
	archiveB64URL := ""
	if len(full.ArchiveBytes) > 0 {
		aSum := sha256.Sum256(full.ArchiveBytes)
		archiveHashHex = hex.EncodeToString(aSum[:])
		if len(full.ArchiveBytes) <= MaxEmbeddedPRArchiveBytes {
			archiveB64URL = base64.RawURLEncoding.EncodeToString(full.ArchiveBytes)
			archiveEmbedded = true
		}
	}

	var blk strings.Builder
	blk.WriteString(PRProofMarkerStart + "\n")
	blk.WriteString(visibleMD + "\n\n")
	blk.WriteString("<details>\n")
	blk.WriteString("<summary>Verify this agent work proof offline (0 cloud accounts)</summary>\n\n")
	blk.WriteString("- **Verify PR proof:** `nektar pr verify` (or `nektar pr verify <PR-URL>`)\n")
	if full.ReceiptToken != "" {
		fmt.Fprintf(&blk, "- **Signed Receipt:** `%s`\n", full.ReceiptToken)
	}
	if archiveHashHex != "" {
		fmt.Fprintf(&blk, "- **Archive SHA-256:** `%s`\n", archiveHashHex)
	}
	fmt.Fprintf(&blk, "- **Truth boundary:** %s\n", receipt.TruthNote)
	fmt.Fprintf(&blk, "- **Event scope:** %s\n", receipt.EventHonestyNote)
	blk.WriteString("</details>\n")
	if archiveEmbedded {
		blk.WriteString("<!-- nektar-proof-archive:" + archiveB64URL + " -->\n")
	}
	blk.WriteString(PRProofMarkerEnd)

	return &PRProofResult{
		OK:               true,
		Title:            preview.Title,
		SourceSpace:      preview.SourceSpace,
		SessionID:        preview.SessionID,
		SignerPub:        full.SignerPub,
		ReceiptToken:     full.ReceiptToken,
		VisibleSHA256:    visHashHex,
		ArchiveSHA256:    archiveHashHex,
		ArchiveEmbedded:  archiveEmbedded,
		SecretsScrubbed:  preview.SecretsScrubbed,
		LockedBlocksKept: preview.LockedBlocksKept,
		MarkdownBlock:    blk.String(),
		TruthNote:        receipt.TruthNote,
	}, nil
}

// MergePRBodyWithProofBlock idempotently inserts or updates a Nektar Verified Agent Work block
// at the bottom of a GitHub PR description, preserving 100% of human prose outside the markers.
func MergePRBodyWithProofBlock(existingBody, proofBlock string) string {
	block := strings.TrimSpace(proofBlock)
	if block == "" {
		return existingBody
	}
	norm := strings.ReplaceAll(existingBody, "\r\n", "\n")
	startIdx := strings.Index(norm, PRProofMarkerStart)
	endIdx := strings.Index(norm, PRProofMarkerEnd)
	if startIdx >= 0 && endIdx > startIdx {
		endAfter := endIdx + len(PRProofMarkerEnd)
		prefix := strings.TrimRight(norm[:startIdx], " \t\n")
		suffix := strings.TrimLeft(norm[endAfter:], " \t\n")
		var parts []string
		if prefix != "" {
			parts = append(parts, prefix)
		}
		parts = append(parts, block)
		if suffix != "" {
			parts = append(parts, suffix)
		}
		return strings.Join(parts, "\n\n") + "\n"
	}
	trimmed := strings.TrimRight(norm, " \t\n")
	if trimmed == "" {
		return block + "\n"
	}
	return trimmed + "\n\n---\n\n" + block + "\n"
}

func extractSignedVisibleHashFromZip(zipBytes []byte) string {
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return ""
	}
	for _, f := range zr.File {
		if !strings.HasSuffix(strings.ToLower(f.Name), ".md") || f.UncompressedSize64 > 2<<20 {
			continue
		}
		rc, oErr := f.Open()
		if oErr != nil {
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(rc, 2<<20))
		_ = rc.Close()
		if m := rePRVisibleHashComment.FindSubmatch(raw); len(m) == 2 {
			return strings.ToLower(string(m[1]))
		}
	}
	return ""
}

// VerifyGitHubPRProofOffline verifies an embedded Nektar GitHub PR Verified Work Card 100% offline:
//  1. Checks the secp256k1 ECDSA signature & Merkle/blob integrity of `<!-- nektar-proof-archive:... -->`.
//  2. Verifies the visible 4-row PR Markdown summary table matches the signed digest inside the archive.
func VerifyGitHubPRProofOffline(ctx context.Context, markdownText string) (*VerifyResult, error) {
	norm := strings.ReplaceAll(markdownText, "\r\n", "\n")
	startIdx := strings.Index(norm, PRProofMarkerStart)
	endIdx := strings.Index(norm, PRProofMarkerEnd)
	if startIdx < 0 || endIdx <= startIdx {
		return nil, errors.New("pr verify: no <!-- nektar-verified-work:start --> block found in PR text")
	}
	block := norm[startIdx : endIdx+len(PRProofMarkerEnd)]

	m := rePRProofArchiveComment.FindStringSubmatch(block)
	if len(m) != 2 {
		return nil, errors.New("pr verify: missing <!-- nektar-proof-archive:... --> payload inside PR block")
	}
	return evaluatePRProofArchivePayload(ctx, block, m[1]), nil
}

func evaluatePRProofArchivePayload(ctx context.Context, block, archiveB64URL string) *VerifyResult {
	zipBytes, err := base64.RawURLEncoding.DecodeString(archiveB64URL)
	if err != nil || len(zipBytes) < 4 {
		return &VerifyResult{
			OK:        false,
			Kind:      "pr_proof",
			Verdict:   "red",
			Reason:    "corrupted or invalid base64url proof archive in PR block",
			TruthNote: receipt.TruthNote,
		}
	}
	if hm := rePRArchiveSHA256Line.FindStringSubmatch(block); len(hm) == 2 {
		zSum := sha256.Sum256(zipBytes)
		actualZipHex := hex.EncodeToString(zSum[:])
		if !strings.EqualFold(actualZipHex, hm[1]) {
			return &VerifyResult{
				OK:        false,
				Kind:      "pr_proof",
				Verdict:   "red",
				Reason:    fmt.Sprintf("embedded proof archive bytes do not match declared Archive SHA-256 (got %s, want %s)", actualZipHex[:12], strings.ToLower(hm[1][:12])),
				TruthNote: receipt.TruthNote,
			}
		}
	}

	rep, vErr := archive.VerifySpaceArchive(ctx, zipBytes, archive.ArchiveVerifyOptions{
		OfflineStructural: true,
		RequireSignature:  true,
	})
	if vErr != nil || rep == nil || !rep.OK {
		reason := "archive signature or content hash verification failed"
		if vErr != nil {
			reason = vErr.Error()
		} else if rep != nil && rep.Reason != "" {
			reason = rep.Reason
		}
		return &VerifyResult{
			OK:            false,
			Kind:          "pr_proof",
			Verdict:       "red",
			Reason:        reason,
			ArchiveReport: rep,
			TruthNote:     receipt.TruthNote,
		}
	}

	comp, fErr := VerifyProofArchiveFaithfulnessDetailed(zipBytes, rep, false)
	if fErr != nil {
		return &VerifyResult{
			OK:            false,
			Kind:          "pr_proof",
			Verdict:       "red",
			Reason:        fErr.Error(),
			ArchiveReport: rep,
			TruthNote:     receipt.TruthNote,
		}
	}

	signedVisHash := extractSignedVisibleHashFromZip(zipBytes)
	if signedVisHash == "" {
		return &VerifyResult{
			OK:            false,
			Kind:          "pr_proof",
			Verdict:       "red",
			Reason:        "signed archive missing visible PR summary table hash commitment",
			ArchiveReport: rep,
			TruthNote:     receipt.TruthNote,
		}
	}
	actualVisHash := computeCanonicalVisiblePRHash(extractVisibleSectionFromPRBlock(block))
	if !strings.EqualFold(actualVisHash, signedVisHash) {
		return &VerifyResult{
			OK:            false,
			Kind:          "pr_proof",
			Verdict:       "red",
			Reason:        fmt.Sprintf("visible PR summary table tampered after signing (got sha256:%s, signed sha256:%s)", actualVisHash[:12], signedVisHash[:12]),
			ArchiveReport: rep,
			TruthNote:     receipt.TruthNote,
		}
	}

	verdict := rep.Verdict
	if verdict == "" {
		verdict = "green"
	}
	reason := "Verified secp256k1 signature, archive integrity, trajectory completeness, and visible PR summary table binding"
	if comp.Completeness == "unsealed_prefix" {
		if verdict == "green" {
			verdict = "amber"
		}
		reason = "Verified signature and table binding · legacy trajectory has no signed session_end closure"
	} else if rep.Finality == "local_signed" || rep.Finality == "mempool_accepted" {
		reason = "Verified signature, trajectory completeness, and table binding · " + rep.Reason
	}

	return &VerifyResult{
		OK:                     true,
		Kind:                   "pr_proof",
		Verdict:                verdict,
		Reason:                 reason,
		ArchiveReport:          rep,
		TrajectoryCompleteness: &comp,
		TruthNote:              receipt.TruthNote,
	}
}

// VerifyGitHubPRProofMarkdown verifies a GitHub PR body or comment containing a Nektar Verified Agent Work block.
func (a *App) VerifyGitHubPRProofMarkdown(ctx context.Context, markdownText string) (*VerifyResult, error) {
	return VerifyGitHubPRProofOffline(ctx, markdownText)
}

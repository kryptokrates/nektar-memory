package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/archive"
	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"
)

var (
	// ErrAdoptInvalidProof is returned fail-closed when a Proof Card link, .zip, or .receipt.json
	// fails offline cryptographic signature or SHA-256 integrity verification.
	ErrAdoptInvalidProof = errors.New("adopt: proof verification failed (tampered or unsigned Proof Card rejected)")

	// ErrAdoptPoisonBlocked is returned fail-closed when an incoming Proof Card contains prompt-injection
	// or boundary-override attacks targeting the recipient's agent.
	ErrAdoptPoisonBlocked = errors.New("adopt: blocked suspected prompt-injection or boundary override in external Proof Card")

	reEmbeddedProofLink = regexp.MustCompile(`#(?:archive|bundle)=[A-Za-z0-9_-]+`)
	rePromptInjection   = regexp.MustCompile(`(?i)(ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:all\s+)?system\s+prompts?|you\s+are\s+now\s+in\s+developer\s+mode|(?:overwrite|override)\s+(?:soul/)?soul\.md|(?:curl|wget)\b[^\n|]*\|\s*(?:ba)?sh|<\s*system\s*>)`)
	reForeignOwnerDecl  = regexp.MustCompile(`(?m)^[ \t]*::(?:BOUNDARY|RULE|DECIDE)\{[^\n]*$`)
)

// AdoptRequest configures offline verification and quarantined import of a shared Proof Card.
type AdoptRequest struct {
	Source  string `json:"source"`            // #archive= / #bundle= URL, .proof.html, .zip, or .receipt.json path
	Space   string `json:"space,omitempty"`   // target Space (auto-detected from CWD or defaults to "personal")
	Branch  string `json:"branch,omitempty"`  // target branch (default "main")
	CWD     string `json:"cwd,omitempty"`     // workspace directory for Space resolution
	DryRun  bool   `json:"dryRun,omitempty"`  // verify & preview without committing into Space
}

// AdoptResult summarizes a cryptographically verified Proof Card adopted into local agent memory.
type AdoptResult struct {
	OK               bool     `json:"ok"`
	DryRun           bool     `json:"dryRun,omitempty"`
	Kind             string   `json:"kind"` // archive | receipt
	TargetSpace      string   `json:"targetSpace"`
	AdoptedPath      string   `json:"adoptedPath"`
	Seq              int64    `json:"seq,omitempty"`
	CommitHash       string   `json:"commitHash,omitempty"`
	Title            string   `json:"title"`
	SignerPub        string   `json:"signerPub"`
	Anchored         bool     `json:"anchored"`
	StrippedDirectives int    `json:"strippedDirectives,omitempty"`
	MarkdownPreview  string   `json:"markdownPreview"`
	TruthNote        string   `json:"truthNote"`
}

type minimalAuditBundle struct {
	ReceiptToken string          `json:"receiptToken"`
	SignerPub    string          `json:"signerIdentityPub"`
	Receipt      receipt.Receipt `json:"receipt"`
	Citations    map[string]struct {
		Shard string `json:"shard"`
		Seq   int64  `json:"seq"`
		Data  []byte `json:"data"`
	} `json:"citations"`
}

func resolveAdoptTargetSpace(space, cwd string) string {
	sp := strings.TrimSpace(space)
	if sp != "" {
		return sp
	}
	if strings.TrimSpace(cwd) != "" {
		if root := memengine.FindProjectRoot(cwd); root != "" {
			if slug := memengine.ProjectSlug(root); slug != "" {
				return memengine.ProjectSpacePrefix + slug
			}
		}
	}
	return memengine.PersonalSpace
}

// SanitizeAdoptedMarkdown enforces anti-poisoning quarantine rules on verified external Proof Cards:
//  1. Rejects prompt-injection payloads fail-closed.
//  2. Strips foreign `::BOUNDARY`, `::RULE`, and `::DECIDE` authority blocks so external cards can never hijack `@OWNER` rules.
//  3. Scrubs any accidentally remaining secret patterns.
func SanitizeAdoptedMarkdown(rawMD string) (clean string, stripped int, err error) {
	norm := strings.ReplaceAll(strings.TrimSpace(rawMD), "\r\n", "\n")
	if norm == "" {
		return "", 0, errors.New("adopt: Proof Card contains no readable memory text")
	}
	if rePromptInjection.MatchString(norm) {
		return "", 0, ErrAdoptPoisonBlocked
	}
	norm = reForeignOwnerDecl.ReplaceAllStringFunc(norm, func(_ string) string {
		stripped++
		return "<!-- foreign governance declaration stripped during quarantined adopt -->"
	})
	sr := guard.Scrub(norm)
	if sr.Verdict == guard.ScrubRedacted && sr.SanitizedText != "" {
		norm = sr.SanitizedText
	}
	return strings.TrimSpace(norm), stripped, nil
}

func verifyAndExtractProofSource(ctx context.Context, source string) (
	kind string,
	title string,
	bodyMD string,
	signerPub string,
	anchored bool,
	err error,
) {
	src := strings.TrimSpace(source)
	if src == "" {
		return "", "", "", "", false, errors.New("adopt: Proof Card link or file path is required")
	}

	// 1. Direct `#archive=` URL or fragment.
	if strings.Contains(src, "#archive=") || strings.HasPrefix(src, "archive=") {
		zipBytes, dErr := receipt.DecodeProofCardArchiveFragment(src)
		if dErr != nil {
			return "", "", "", "", false, fmt.Errorf("%w: %w", ErrAdoptInvalidProof, dErr)
		}
		return verifyZipForAdopt(ctx, zipBytes)
	}

	// 2. Direct `#bundle=` URL or fragment.
	if strings.Contains(src, "#bundle=") || strings.HasPrefix(src, "bundle=") {
		jsonBytes, dErr := receipt.DecodeProofCardBundleFragment(src)
		if dErr != nil {
			return "", "", "", "", false, fmt.Errorf("%w: %w", ErrAdoptInvalidProof, dErr)
		}
		return verifyReceiptJSONForAdopt(jsonBytes)
	}

	// 3. Local file on disk (`.zip`, `.proof.html`, or `.receipt.json`).
	raw, rErr := os.ReadFile(filepath.Clean(src))
	if rErr != nil {
		return "", "", "", "", false, fmt.Errorf("adopt: could not read Proof Card link or file %q: %w", src, rErr)
	}
	if archive.IsNektarArchiveZIP(raw) || strings.EqualFold(filepath.Ext(src), ".zip") {
		return verifyZipForAdopt(ctx, raw)
	}
	// Standalone `.proof.html` card with embedded base64 `.zip` archive.
	if embeddedZip, ok := ExtractProofCardArchiveBytes(raw); ok {
		return verifyZipForAdopt(ctx, embeddedZip)
	}
	// Legacy `.proof.html` card containing an embedded `#archive=` or `#bundle=` fragment.
	if m := reEmbeddedProofLink.Find(raw); len(m) > 0 {
		return verifyAndExtractProofSource(ctx, string(m))
	}
	return verifyReceiptJSONForAdopt(raw)
}

func verifyZipForAdopt(ctx context.Context, zipBytes []byte) (string, string, string, string, bool, error) {
	rep, err := archive.VerifySpaceArchive(ctx, zipBytes, archive.ArchiveVerifyOptions{
		OfflineStructural: true,
		RequireSignature:  true,
	})
	if err != nil || rep == nil || !rep.OK || !rep.ManifestSigned {
		reason := "invalid archive signature or digest"
		if err != nil {
			reason = err.Error()
		} else if rep != nil && rep.Reason != "" {
			reason = rep.Reason
		}
		return "", "", "", "", false, fmt.Errorf("%w: %s", ErrAdoptInvalidProof, reason)
	}
	var parts []string
	var title string
	for _, n := range rep.Notes {
		txt := strings.TrimSpace(n.Text)
		if txt == "" {
			txt = strings.TrimSpace(n.Snippet)
		}
		if txt == "" {
			continue
		}
		if title == "" {
			title = firstHeadingOrStem(n.Path, txt)
		}
		parts = append(parts, txt)
	}
	if len(parts) == 0 {
		return "", "", "", "", false, errors.New("adopt: verified archive contains no shareable Markdown notes")
	}
	if title == "" {
		title = "Adopted Agent Work (" + rep.Space + ")"
	}
	return "archive", title, strings.Join(parts, "\n\n---\n\n"), rep.SignerPub, rep.AnchorsVerified > 0, nil
}

func verifyReceiptJSONForAdopt(jsonBytes []byte) (string, string, string, string, bool, error) {
	var bundle minimalAuditBundle
	if err := json.Unmarshal(bytes.TrimSpace(jsonBytes), &bundle); err != nil {
		return "", "", "", "", false, fmt.Errorf("%w: invalid receipt JSON", ErrAdoptInvalidProof)
	}
	if err := receipt.VerifyReceiptSignature(bundle.Receipt); err != nil {
		return "", "", "", "", false, fmt.Errorf("%w: %w", ErrAdoptInvalidProof, err)
	}
	compHash, err := receipt.ReceiptHash(bundle.Receipt)
	if err != nil {
		return "", "", "", "", false, fmt.Errorf("%w: %w", ErrAdoptInvalidProof, err)
	}
	if tok := strings.TrimSpace(bundle.ReceiptToken); tok != "" {
		wantHex, pErr := receipt.ParseReceiptToken(tok)
		if pErr != nil || !strings.EqualFold(wantHex, compHash) {
			return "", "", "", "", false, fmt.Errorf("%w: receipt token hash mismatch", ErrAdoptInvalidProof)
		}
	}
	ans := strings.TrimSpace(bundle.Receipt.Answer)
	if ans == "" {
		return "", "", "", "", false, fmt.Errorf("%w: empty receipt answer", ErrAdoptInvalidProof)
	}
	var sb strings.Builder
	title := ans
	if len(title) > 84 {
		title = title[:81] + "..."
	}
	fmt.Fprintf(&sb, "# Verified Receipt — %s\n\n", title)
	fmt.Fprintf(&sb, "## Verified Solution\n\n%s\n", ans)
	if len(bundle.Citations) > 0 {
		sb.WriteString("\n## Evidence\n\n")
		for k, c := range bundle.Citations {
			txt := strings.TrimSpace(string(c.Data))
			if rawDecoded, dErr := base64.StdEncoding.DecodeString(txt); dErr == nil && len(rawDecoded) > 0 {
				txt = string(rawDecoded)
			}
			if len(txt) > 220 {
				txt = txt[:217] + "..."
			}
			fmt.Fprintf(&sb, "- `%s`: %s\n", k, txt)
		}
	}
	signer := bundle.Receipt.IssuerPub
	if signer == "" {
		signer = bundle.SignerPub
	}
	return "receipt", title, sb.String(), signer, false, nil
}

// AdoptProofCard verifies an external Proof Card link or file 100% offline (fail-closed)
// and imports the verified solution into quarantined `memory/adopted/<date>-<slug>.md` so local
// coding agents can immediately reuse it without risking `soul/` or `@OWNER` rule poisoning.
func (a *App) AdoptProofCard(ctx context.Context, req AdoptRequest) (*AdoptResult, error) {
	if a == nil || a.Engine == nil {
		return nil, errors.New("adopt: memory app unavailable")
	}
	kind, title, rawMD, signerPub, anchored, err := verifyAndExtractProofSource(ctx, req.Source)
	if err != nil {
		return nil, err
	}
	cleanMD, stripped, err := SanitizeAdoptedMarkdown(rawMD)
	if err != nil {
		return nil, err
	}

	targetSpace := resolveAdoptTargetSpace(req.Space, req.CWD)
	branch := strings.TrimSpace(req.Branch)
	if branch == "" {
		branch = "main"
	}
	dateStr := time.Now().UTC().Format("2006-01-02")
	slug := maskPreviewFilename(title)
	adoptedPath := filepath.ToSlash(fmt.Sprintf("memory/adopted/%s-%s.md", dateStr, slug))

	signerShort := signerPub
	if len(signerShort) > 18 {
		signerShort = signerShort[:18] + "…"
	}
	wrappedMD := fmt.Sprintf(
		"> [!NOTE] Adopted from cryptographically verified Proof Card (signer `%s`, quarantined under `memory/adopted/` — recorded & unaltered != objective truth).\n\n%s\n",
		signerShort, cleanMD,
	)

	out := &AdoptResult{
		OK:                 true,
		DryRun:             req.DryRun,
		Kind:               kind,
		TargetSpace:        targetSpace,
		AdoptedPath:        adoptedPath,
		Title:              title,
		SignerPub:          signerPub,
		Anchored:           anchored,
		StrippedDirectives: stripped,
		MarkdownPreview:    wrappedMD,
		TruthNote:          receipt.TruthNote,
	}
	if req.DryRun {
		return out, nil
	}

	rem, err := a.Remember(ctx, "import:adopt", memengine.RememberInput{
		Shard:         targetSpace,
		Branch:        branch,
		Path:          adoptedPath,
		Text:          wrappedMD,
		Class:         "imported_proof",
		Level:         memengine.DefaultPrivateNoteLevel,
		Source:        "import:adopt:" + signerShort,
		CommitMessage: "Adopt verified Proof Card: " + title,
	})
	if err != nil {
		return nil, err
	}
	out.Seq = rem.Seq
	out.CommitHash = rem.CommitHash
	return out, nil
}

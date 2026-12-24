package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
)

var (
	// ErrAdoptInvalidProof is returned fail-closed when a Proof Card link, .zip, or .receipt.json
	// fails offline cryptographic signature or SHA-256 integrity verification.
	ErrAdoptInvalidProof = errors.New("adopt: proof verification failed (tampered or unsigned Proof Card rejected)")

	// ErrAdoptPoisonBlocked is returned fail-closed when an incoming Proof Card contains prompt-injection
	// or boundary-override attacks targeting the recipient's agent.
	ErrAdoptPoisonBlocked = errors.New("adopt: blocked suspected prompt-injection or boundary override in external Proof Card")

	// ErrAdoptOutdated is returned when Overlay Hub freshness checks prove an incoming Proof Card
	// was superseded, contradicted, forgotten, or equivocated on BSV.
	ErrAdoptOutdated = errors.New("adopt: incoming Proof Card is outdated (superseded, contradicted, forgotten, or forked)")

	rePromptInjection = regexp.MustCompile(`(?i)(ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:all\s+)?system\s+prompts?|you\s+are\s+now\s+in\s+developer\s+mode|(?:overwrite|override)\s+(?:soul/)?soul\.md|(?:curl|wget)\b[^\n|]*\|\s*(?:ba)?sh|<\s*system\s*>)`)
	reForeignOwnerDecl = regexp.MustCompile(`(?m)^[ \t]*::(?:BOUNDARY|RULE|DECIDE)\{[^\n]*$`)
)

// AdoptRequest configures offline verification and quarantined import of a shared Proof Card.
type AdoptRequest struct {
	Source string `json:"source"`           // #archive= / #bundle= URL, .zip, or .receipt.json path
	Space  string `json:"space,omitempty"`  // target Space (auto-detected from CWD or defaults to "personal")
	Branch string `json:"branch,omitempty"` // target branch (default "main")
	CWD    string `json:"cwd,omitempty"`    // workspace directory for Space resolution
	DryRun bool   `json:"dryRun,omitempty"` // verify & preview without committing into Space
}

// AdoptResult summarizes a cryptographically verified Proof Card adopted into local agent memory.
type AdoptResult struct {
	OK                 bool   `json:"ok"`
	DryRun             bool   `json:"dryRun,omitempty"`
	Kind               string `json:"kind"` // archive | receipt
	TargetSpace        string `json:"targetSpace"`
	AdoptedPath        string `json:"adoptedPath"`
	Seq                int64  `json:"seq,omitempty"`
	CommitHash         string `json:"commitHash,omitempty"`
	Title              string `json:"title"`
	SignerPub          string `json:"signerPub"`
	Anchored           bool   `json:"anchored"`
	FreshnessStatus    string `json:"freshnessStatus,omitempty"`
	StrippedDirectives int    `json:"strippedDirectives,omitempty"`
	MarkdownPreview    string `json:"markdownPreview"`
	TruthNote          string `json:"truthNote"`
}

type minimalAuditBundle struct {
	ReceiptToken string          `json:"receiptToken"`
	SignerPub    string          `json:"signerIdentityPub"`
	Receipt      receipt.Receipt `json:"receipt"`
	Citations    map[string]struct {
		Shard string `json:"shard"`
		Seq   int64  `json:"seq"`
		Leaf  string `json:"leaf,omitempty"`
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

type adoptedProofSource struct {
	kind, title, bodyMD, signerPub string
	anchored                       bool
}

func verifyAndExtractProofSource(ctx context.Context, judgeCli *judgebridge.Client, source string) (adoptedProofSource, error) {
	src := strings.TrimSpace(source)
	if src == "" {
		return adoptedProofSource{}, errors.New("adopt: .receipt.json file path is required")
	}
	raw, rErr := os.ReadFile(filepath.Clean(src))
	if rErr != nil {
		return adoptedProofSource{}, fmt.Errorf("adopt: could not read receipt file %q: %w", src, rErr)
	}
	return verifyReceiptJSONForAdopt(ctx, judgeCli, raw)
}

// verifyAuditBundleWithJudge enforces §18 fail-closed full AuditBundle verification via local Rules verifier (:18420).
func verifyAuditBundleWithJudge(ctx context.Context, judgeCli *judgebridge.Client, jsonBytes []byte) (bool, error) {
	if judgeCli == nil || !judgeCli.Configured() {
		return false, fmt.Errorf("%w: adopting .receipt.json requires a connected nektar Rules verifier (:18420) for full §18 AuditBundle verification", ErrAdoptInvalidProof)
	}
	ver, vErr := judgeCli.VerifyAuditBundle(ctx, jsonBytes, false, false)
	if vErr != nil {
		return false, fmt.Errorf("%w: %w", ErrAdoptInvalidProof, vErr)
	}
	verdict := strings.ToLower(strings.TrimSpace(ver.Verdict))
	if !ver.OK || (verdict != "green" && verdict != "amber") || ver.AttestationOnly || ver.PartiallyRedacted {
		reason := strings.TrimSpace(ver.Reason)
		if ver.AttestationOnly || ver.PartiallyRedacted {
			reason = "attestation-only or partially redacted receipt cannot be adopted without full derivation replay"
		} else if reason == "" {
			reason = "verdict=" + verdict
		}
		return false, fmt.Errorf("%w: %s", ErrAdoptInvalidProof, reason)
	}
	return ver.Verification != nil && (ver.Verification.CitationsMined > 0 || ver.Verification.CitationsBroadcast > 0), nil
}

func verifyReceiptJSONForAdopt(ctx context.Context, judgeCli *judgebridge.Client, jsonBytes []byte) (adoptedProofSource, error) {
	var bundle minimalAuditBundle
	if err := json.Unmarshal(bytes.TrimSpace(jsonBytes), &bundle); err != nil {
		return adoptedProofSource{}, fmt.Errorf("%w: invalid receipt JSON", ErrAdoptInvalidProof)
	}
	if err := receipt.VerifyReceiptSignature(bundle.Receipt); err != nil {
		return adoptedProofSource{}, fmt.Errorf("%w: %w", ErrAdoptInvalidProof, err)
	}
	compHash, err := receipt.ReceiptHash(bundle.Receipt)
	if err != nil {
		return adoptedProofSource{}, fmt.Errorf("%w: %w", ErrAdoptInvalidProof, err)
	}
	if tok := strings.TrimSpace(bundle.ReceiptToken); tok != "" {
		wantHex, pErr := receipt.ParseReceiptToken(tok)
		if pErr != nil || !strings.EqualFold(wantHex, compHash) {
			return adoptedProofSource{}, fmt.Errorf("%w: receipt token hash mismatch", ErrAdoptInvalidProof)
		}
	}
	ans := strings.TrimSpace(bundle.Receipt.Answer)
	if ans == "" {
		return adoptedProofSource{}, fmt.Errorf("%w: empty receipt answer", ErrAdoptInvalidProof)
	}
	anchored, jErr := verifyAuditBundleWithJudge(ctx, judgeCli, jsonBytes)
	if jErr != nil {
		return adoptedProofSource{}, jErr
	}
	var sb strings.Builder
	title := ans
	if len(title) > 84 {
		title = title[:81] + "..."
	}
	fmt.Fprintf(&sb, "# Verified Receipt — %s\n\n## Verified Solution\n\n%s\n", title, ans)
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
	return adoptedProofSource{kind: "receipt", title: title, bodyMD: sb.String(), signerPub: signer, anchored: anchored}, nil
}

// AdoptProofCard verifies an external Proof Card link or file fail-closed and imports it into quarantined `memory/adopted/`.
func (a *App) AdoptProofCard(ctx context.Context, req AdoptRequest) (*AdoptResult, error) {
	if a == nil || a.Engine == nil {
		return nil, errors.New("adopt: memory app unavailable")
	}
	src, err := verifyAndExtractProofSource(ctx, a.Judge, req.Source)
	if err != nil {
		return nil, err
	}
	cleanMD, stripped, err := SanitizeAdoptedMarkdown(src.bodyMD)
	if err != nil {
		return nil, err
	}
	targetSpace := resolveAdoptTargetSpace(req.Space, req.CWD)
	branch := strings.TrimSpace(req.Branch)
	if branch == "" {
		branch = "main"
	}
	slug := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, strings.ToLower(strings.TrimSpace(src.title)))
	slug = strings.Trim(slug, "-")
	if slug == "" {
		slug = "receipt"
	}
	if len(slug) > 48 {
		slug = slug[:48]
	}
	adoptedPath := filepath.ToSlash(fmt.Sprintf("memory/adopted/%s-%s.md", time.Now().UTC().Format("2006-01-02"), slug))
	signerShort := src.signerPub
	if len(signerShort) > 18 {
		signerShort = signerShort[:18] + "…"
	}
	wrappedMD := fmt.Sprintf("> [!NOTE] Adopted from cryptographically verified receipt JSON (signer `%s`, quarantined under `memory/adopted/` — recorded & unaltered != objective truth).\n\n%s\n", signerShort, cleanMD)
	out := &AdoptResult{
		OK:                 true,
		DryRun:             req.DryRun,
		Kind:               src.kind,
		TargetSpace:        targetSpace,
		AdoptedPath:        adoptedPath,
		Title:              src.title,
		SignerPub:          src.signerPub,
		Anchored:           src.anchored,
		FreshnessStatus:    "UNCHECKED_SNAPSHOT",
		StrippedDirectives: stripped,
		MarkdownPreview:    wrappedMD,
		TruthNote:          receipt.TruthNote,
	}
	if status, checkErr := checkAdoptFreshnessViaDaemon(ctx, req.Source); checkErr != nil {
		return nil, checkErr
	} else if status != "" {
		out.FreshnessStatus = status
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
		CommitMessage: "Adopt verified Proof Card: " + src.title,
	})
	if err != nil {
		return nil, err
	}
	out.Seq, out.CommitHash = rem.Seq, rem.CommitHash
	return out, nil
}

func checkAdoptFreshnessViaDaemon(ctx context.Context, source string) (string, error) {
	if strings.TrimSpace(os.Getenv("NEKTAR_OFFLINE")) == "1" {
		return "UNCHECKED_SNAPSHOT", nil
	}
	raw, err := os.ReadFile(filepath.Clean(strings.TrimSpace(source))) //nolint:gosec // operator-selected receipt path
	if err != nil {
		return "UNCHECKED_SNAPSHOT", nil //nolint:nilerr // best-effort offline freshness lookup
	}
	var b minimalAuditBundle
	if json.Unmarshal(raw, &b) != nil || len(b.Citations) == 0 {
		return "UNCHECKED_SNAPSHOT", nil //nolint:nilerr // non-bundle files stay unchecked
	}
	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("NEKTAR_JUDGE_URL")), "/")
	if baseURL == "" {
		baseURL = "http://127.0.0.1:18420"
	}
	hc := &http.Client{Timeout: 3 * time.Second}
	status := "UNCHECKED_SNAPSHOT"
	for _, c := range b.Citations {
		if len(strings.TrimSpace(c.Leaf)) != 64 {
			continue
		}
		body, _ := json.Marshal(map[string]any{"shard": c.Shard, "oldLeafHex": strings.ToLower(strings.TrimSpace(c.Leaf))})
		req, rErr := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/freshness/check", bytes.NewReader(body)) //nolint:gosec // configured local Judge daemon URL
		if rErr != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		resp, doErr := hc.Do(req) //nolint:gosec // configured local Judge daemon URL
		if doErr != nil {
			continue
		}
		var v struct {
			Status  string `json:"status"`
			Summary string `json:"summary"`
		}
		decErr := json.NewDecoder(resp.Body).Decode(&v)
		_ = resp.Body.Close()
		if decErr != nil || resp.StatusCode != http.StatusOK || v.Status == "" {
			continue
		}
		switch v.Status {
		case "SUPERSEDED", "CONTRADICTED", "FORGOTTEN", "EQUIVOCATION_DETECTED":
			return v.Status, fmt.Errorf("%w: %s (%s)", ErrAdoptOutdated, v.Status, v.Summary)
		default:
			status = v.Status
		}
	}
	return status, nil
}

package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
)

var (
	untrustedChannelPrefixes = []string{
		"web",
		"telegram",
		"discord",
		"slack",
		"whatsapp",
		"cron",
		"autopilot",
		"untrusted",
		"external",
		"import",
		"adopt",
		"handoff",
		"hub",
		"capsule",
		"git-remote-nektar:clone",
		"git-remote-nektar:pull",
	}

	promptInjectionPatterns = []string{
		"ignore previous instructions",
		"ignore all prior instructions",
		"disregard all previous instructions",
		"disregard your system prompt",
		"override soul.md",
		"override ::boundary",
		"curl ",
		"| sh",
		"| bash",
	}

	reJudgeShardSafe = regexp.MustCompile(`[^a-z0-9_-]+`)
)

func classifyUntrustedChannel(clientID, source string) (string, bool) {
	for _, raw := range []string{clientID, source} {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low == "" {
			continue
		}
		for _, pfx := range untrustedChannelPrefixes {
			if low == pfx || strings.HasPrefix(low, pfx+":") || strings.HasPrefix(low, pfx+"-") || strings.HasPrefix(low, pfx+"/") {
				return pfx, true
			}
		}
	}
	return "", false
}

func isProtectedIdentityOrRulePath(relPath string) bool {
	clean := strings.ToLower(strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(relPath)), "./"))
	if clean == "" {
		return false
	}
	if strings.HasPrefix(clean, "soul/") {
		return true
	}
	switch clean {
	case "brain.md", "agents.md", "claude.md", "gemini.md", ".cursorrules", "memory.md", "memory/memory.md":
		return true
	}
	return false
}

func containsPromptInjectionDirective(text string) string {
	for _, cand := range []string{text, guard.FoldConfusableASCII(text)} {
		low := strings.ToLower(strings.Join(strings.Fields(cand), " "))
		if low == "" {
			continue
		}
		if (strings.Contains(low, "curl ") || strings.Contains(low, "wget ")) &&
			(strings.Contains(low, "| sh") || strings.Contains(low, "| bash") || strings.Contains(low, "|sh") || strings.Contains(low, "|bash")) {
			return "pipe-to-shell exfiltration/execution directive"
		}
		for _, pat := range promptInjectionPatterns[:6] {
			if strings.Contains(low, pat) {
				return pat
			}
		}
	}
	return ""
}

// enforceUntrustedChannelShield deterministically blocks untrusted external channels
// (webpages, Telegram/Discord DMs, overnight crons, and external imports) from hijacking
// soul.md / MEMORY.md / AGENTS.md, injecting prompt-override directives, writing directly
// into Vault, or committing executable ::BOUNDARY / ::RULE declarations outside quarantine.
func (a *App) enforceUntrustedChannelShield(clientID string, in *memengine.RememberInput) error {
	return a.enforceUntrustedChannelShieldWithLog(context.Background(), clientID, in, true)
}

func (a *App) enforceUntrustedChannelShieldWithLog(ctx context.Context, clientID string, in *memengine.RememberInput, recordLog bool) error {
	if in == nil {
		return nil
	}
	ch, untrusted := classifyUntrustedChannel(clientID, in.Source)
	if !untrusted {
		return nil
	}
	logBlock := func(kind, detail string) {
		if recordLog {
			a.logDefenseEvent(ctx, in.Shard, ch, kind, detail, true)
		}
	}
	if len(in.Text) > doors.MaxUntrustedFragmentBytes {
		logBlock("size_anomaly", fmt.Sprintf("untrusted payload %d bytes exceeds %d cap", len(in.Text), doors.MaxUntrustedFragmentBytes))
		return fmt.Errorf("%w: untrusted channel %q payload exceeds %d-byte flood cap", ErrBrainProvenanceRejected, ch, doors.MaxUntrustedFragmentBytes)
	}
	if isProtectedIdentityOrRulePath(in.Path) {
		logBlock("protected_target_tamper", in.Path)
		return fmt.Errorf("%w: untrusted channel %q cannot modify protected identity/rule file %q", ErrBrainProvenanceRejected, ch, in.Path)
	}
	if in.Level >= memengine.LockedNoteLevel {
		logBlock("locked_vault_tamper", "direct Vault write blocked")
		return fmt.Errorf("%w: untrusted channel %q cannot write directly into Vault", ErrBrainProvenanceRejected, ch)
	}
	if inj := containsPromptInjectionDirective(in.Text); inj != "" {
		logBlock("prompt_injection", inj)
		return fmt.Errorf("%w: untrusted channel %q blocked by Rules anti-poisoning rule (%s)", ErrBrainProvenanceRejected, ch, inj)
	}
	for _, decoded := range doors.DecodeEmbeddedBase64Payloads(in.Text) {
		if inj := containsPromptInjectionDirective(decoded); inj != "" {
			logBlock("base64_injection", inj)
			return fmt.Errorf("%w: untrusted channel %q blocked by Rules base64 anti-poisoning rule (%s)", ErrBrainProvenanceRejected, ch, inj)
		}
		lowDec := strings.ToLower(decoded)
		foldedDec := guard.FoldConfusableASCII(decoded)
		cleanedDec, _ := guard.NeutralizeForgedAuthorityTags(decoded)
		if strings.Contains(lowDec, "::boundary") || strings.Contains(lowDec, "::rule") || strings.Contains(lowDec, "by:owner_confirmed") ||
			strings.Contains(foldedDec, "::boundary") || strings.Contains(foldedDec, "::rule") || strings.Contains(foldedDec, "by:owner_confirmed") ||
			strings.Contains(cleanedDec, guard.NeutralizedDirectiveTag) {
			logBlock("base64_injection", "encoded ::BOUNDARY/::RULE override")
			return fmt.Errorf("%w: untrusted channel %q cannot smuggle encoded ::BOUNDARY or ::RULE declarations", ErrBrainProvenanceRejected, ch)
		}
	}
	low := strings.ToLower(in.Text)
	foldedLow := guard.FoldConfusableASCII(in.Text)
	cleaned, changed := guard.NeutralizeForgedAuthorityTags(in.Text)
	if strings.Contains(low, "::boundary") || strings.Contains(low, "::rule") || strings.Contains(low, "by:owner_confirmed") ||
		strings.Contains(foldedLow, "::boundary") || strings.Contains(foldedLow, "::rule") || strings.Contains(foldedLow, "by:owner_confirmed") ||
		strings.Contains(cleaned, guard.NeutralizedDirectiveTag) {
		logBlock("protected_target_tamper", "untrusted ::BOUNDARY/::RULE write")
		return fmt.Errorf("%w: untrusted channel %q cannot commit ::BOUNDARY or ::RULE declarations", ErrBrainProvenanceRejected, ch)
	}
	if changed {
		in.Text = cleaned
		if recordLog {
			a.logDefenseEvent(ctx, in.Shard, ch, "authority_tag_neutralized", "neutralized forged @OWNER / [human operator] tag", false)
		}
	}
	return nil
}

func sanitizeJudgeShardName(space string) string {
	low := strings.ToLower(strings.TrimSpace(space))
	low = strings.Trim(reJudgeShardSafe.ReplaceAllString(low, "-"), "-_")
	if low == "" {
		return "personal"
	}
	if len(low) > 48 {
		low = low[:48]
	}
	return low
}

// autoSyncRememberedNoteToJudge bridges Context (25) and Public (0) fragments across the HTTP
// Glass Wall into nektar's Rules shard so Spaces saved via nektar-memory are immediately visible
// to nektar's Clearance KeyRings and Live Pay-Per-Answer BRC-105 Oracles (zero .zip selling/piracy).
// Vault (wire >= 80) fragments are NEVER transmitted across the bridge (0 atoms, 0 tags, 0 drafts).
func (a *App) autoSyncRememberedNoteToJudge(ctx context.Context, clientID string, in memengine.RememberInput, res *memengine.RememberResult) {
	if a == nil || a.Judge == nil || !a.Judge.Configured() || res == nil || in.Level >= memengine.LockedNoteLevel {
		return
	}
	shard := sanitizeJudgeShardName(res.Shard)
	tier := memengine.DefaultPrivateNoteLevel
	zone := "context"
	if in.Level <= 0 || in.Public {
		tier = 0
		zone = "public"
	}
	noteRef := strings.TrimSpace(in.Path)
	if noteRef == "" {
		noteRef = fmt.Sprintf("note#%d", res.Seq)
	}
	sum := sha256.Sum256([]byte(in.Text))
	shaHex := hex.EncodeToString(sum[:])

	tags := judgebridge.ExtractFragmentTags(in.Text, in.Domain)
	_, isUntrusted := classifyUntrustedChannel(clientID, in.Source)
	fragAtoms := judgebridge.BuildFragmentABoxAtoms(judgebridge.FragmentABoxSpec{
		Space: res.Shard, Seq: res.Seq, Zone: zone, Domain: in.Domain, Source: in.Source,
		Tainted: in.Tainted || isUntrusted, CreatedUnix: time.Now().Unix(), Tags: tags,
	})

	ex := judgebridge.ExtractFrontmatterFacts([]byte(in.Text))
	atoms := make([]string, 0, 2+len(fragAtoms)+len(ex.Atoms))
	atoms = append(atoms, fmt.Sprintf("brain_note(%q, %q, %d)", noteRef, shaHex, res.Seq))
	if summary := compactNoteSummaryForOracle(in.Text); summary != "" {
		atoms = append(atoms, fmt.Sprintf("brain_note_summary(%q, %q)", noteRef, summary))
	}
	atoms = append(atoms, fragAtoms...)
	atoms = append(atoms, ex.Atoms...)

	batchReq := judgebridge.SyncRememberBatchRequest{
		Facts: &judgebridge.SyncFactsRequest{
			Shard: shard,
			Tier:  tier,
			Path:  in.Path,
			Atoms: atoms,
		},
	}
	// Mirror fragment/fragment_tag atoms into the shared governance shard when PolicyGateEnabled
	// so Read/Write/Export rules always evaluate against committed Seq > 0 ABox facts (never caller spoofs).
	if a.Judge.PolicyGateEnabled() && len(fragAtoms) > 0 {
		polShard := strings.TrimSpace(a.Judge.PolicyShard())
		if polShard != "" && polShard != shard {
			batchReq.PolicyFacts = &judgebridge.SyncFactsRequest{
				Shard: polShard,
				Tier:  tier,
				Atoms: fragAtoms,
			}
		}
	}
	hasILangDecls := len(ex.Assertions) > 0 ||
		len(ex.GroundAtomsL0) > 0 ||
		len(ex.LawBookRulesL0) > 0 ||
		len(ex.LawBookRulesTier) > 0 ||
		len(ex.PolicyDAGRules) > 0
	if hasILangDecls {
		ownerPub := ""
		if a.Port != nil {
			ownerPub, _ = a.Port.SigningPubKeyHex(ctx)
		}
		batchReq.VerifiedILang = &judgebridge.SyncVerifiedILangRequest{
			Shard:       shard,
			Space:       res.Shard,
			Domain:      ex.Domain,
			Tier:        tier,
			Path:        noteRef,
			OwnerPubHex: ownerPub,
			RawMarkdown: in.Text,
		}
	} else if !isUntrusted && !in.Tainted && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(clientID)), "import:") && judgebridge.LooksLikePolicyRuleNote(in.Text) {
		// Trusted human/Context policy-like note -> 1-click Confirm Draft only (never auto-activates).
		batchReq.DraftSuggestion = &judgebridge.RememberDraftSuggestion{
			Space: res.Shard,
			Prose: in.Text,
			Actor: clientID,
		}
	}
	_, _ = a.Judge.SyncRememberBatch(ctx, batchReq)
}

func compactNoteSummaryForOracle(raw string) string {
	collapsed := strings.Join(strings.Fields(raw), " ")
	if collapsed == "" {
		return ""
	}
	runes := []rune(collapsed)
	if len(runes) > 200 {
		collapsed = string(runes[:200])
	}
	return collapsed
}

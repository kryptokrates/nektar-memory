package judgebridge

import (
	"fmt"
	"slices"
	"strings"
)

var deterministicTopicKeywords = []struct {
	tag   string
	words []string
}{
	{tag: "medical", words: []string{"diagnosis", "patient", "prescription", "medication", "blood test", "allergy", "medical record", "clinic", "hospital", "symptom"}},
	{tag: "financial", words: []string{"invoice", "bank account", "iban", "salary", "payroll", "tax return", "credit card", "wire transfer", "billing"}},
	{tag: "credentials", words: []string{"password", "api key", "private key", "seed phrase", "mnemonic", "access token", "bearer token", "ssh key"}},
	{tag: "legal", words: []string{"nda", "contract", "attorney", "lawsuit", "subpoena", "compliance", "confidential agreement"}},
	{tag: "personal", words: []string{"passport", "ssn", "social security", "driver license", "home address", "birthday"}},
}

var policyCuePhrases = []string{
	"block all tool", "block tool calls", "forbid ", "never let ", "do not allow ", "don't allow ",
	"must not ", "ban ", "prohibit ", "require approval", "only allow ", "block reading ",
	"block writing ", "block deleting ", "block exporting ", "if an agent ", "when an agent ",
}

// ExtractFragmentTags deterministically extracts normalized lowercase topic tags from
// fragment content (#hashtags, domain, and keyword classifiers) with zero LLM calls and
// zero dependence on caller-chosen Path.
func ExtractFragmentTags(text, domain string) []string {
	var tags []string
	add := func(raw string) {
		slug := normalizeTagSlug(raw)
		if slug == "" || slug == "default" || len(slug) > 40 {
			return
		}
		if !slices.Contains(tags, slug) {
			tags = append(tags, slug)
		}
	}
	if d := strings.TrimSpace(domain); d != "" && !strings.EqualFold(d, "default") {
		add(d)
	}
	for line := range strings.SplitSeq(text, "\n") {
		trim := strings.TrimSpace(line)
		// Skip Markdown headings (# Title, ## Section) so headings don't pollute hashtags.
		if strings.HasPrefix(trim, "# ") || strings.HasPrefix(trim, "##") {
			continue
		}
		for tok := range strings.FieldsSeq(trim) {
			if !strings.HasPrefix(tok, "#") || len(tok) < 3 {
				continue
			}
			cand := strings.TrimRight(tok[1:], ",.;:!?)\"]}'")
			if isHexColorTag(cand) {
				continue
			}
			add(cand)
		}
	}
	low := strings.ToLower(text)
	for _, cat := range deterministicTopicKeywords {
		for _, w := range cat.words {
			if strings.Contains(low, w) {
				add(cat.tag)
				break
			}
		}
	}
	return tags
}

// FragmentABoxSpec carries metadata for projecting a committed non-Vault fragment into ground Mangle atoms.
type FragmentABoxSpec struct {
	Space       string
	Seq         int64
	Zone        string
	Domain      string
	Source      string
	Stratum     string
	Tainted     bool
	CreatedUnix int64
	Tags        []string
}

// BuildFragmentABoxAtoms emits canonical Seq > 0 ground ABox facts synced into nektar's Rules shard.
// These atoms are persisted under Seq > 0 (never caller-spoofable Seq == 0 QueryFacts).
func BuildFragmentABoxAtoms(in FragmentABoxSpec) []string {
	sp := strings.TrimSpace(in.Space)
	if sp == "" || in.Seq <= 0 {
		return nil
	}
	z := strings.ToLower(strings.TrimSpace(in.Zone))
	if z != "public" {
		z = "context"
	}
	dom := strings.TrimSpace(in.Domain)
	if dom == "" {
		dom = "default"
	}
	src := strings.TrimSpace(in.Source)
	if src == "" {
		src = "owner"
	}
	tStr := "false"
	if in.Tainted {
		tStr = "true"
	}
	out := make([]string, 0, 2+len(in.Tags))
	out = append(out, fmt.Sprintf("fragment(%q, %d, %q, %q, %q, %q, %d)", sp, in.Seq, z, dom, src, tStr, in.CreatedUnix))
	if st := strings.ToLower(strings.TrimSpace(in.Stratum)); st != "" {
		out = append(out, fmt.Sprintf("fragment_stratum(%q, %d, %q)", sp, in.Seq, st))
	}
	for _, tag := range in.Tags {
		if slug := normalizeTagSlug(tag); slug != "" {
			out = append(out, fmt.Sprintf("fragment_tag(%q, %d, %q)", sp, in.Seq, slug))
		}
	}
	return out
}

// LooksLikePolicyRuleNote is a fast deterministic trigger checking whether a saved
// trusted Memory Fragment likely expresses an enforceable rule (creating a Draft only,
// never auto-activating without human approval).
func LooksLikePolicyRuleNote(text string) bool {
	s := strings.TrimSpace(text)
	if len(s) < 10 || len(s) > 600 || strings.HasSuffix(s, "?") {
		return false
	}
	low := " " + strings.ToLower(s) + " "
	for _, cue := range policyCuePhrases {
		if strings.Contains(low, cue) {
			return true
		}
	}
	return false
}

func normalizeTagSlug(s string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 && (r == '-' || r == '_') {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func isHexColorTag(s string) bool {
	if len(s) != 3 && len(s) != 6 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

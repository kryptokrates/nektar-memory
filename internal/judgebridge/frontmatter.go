package judgebridge

import (
	"bytes"
	"strings"

	"github.com/kryptokrates/nektar-core/ilangcore"
	"github.com/kryptokrates/nektar-memory/internal/ilang"
	"gopkg.in/yaml.v3"

	"github.com/kryptokrates/nektar-core/protocol"
)

// ExtractedMarkdownFacts holds structured Rules facts AND compiled iLang v5.0 assertions/boundaries/rules
// declared inside a Markdown document via YAML frontmatter (`nektar_shard`, `nektar_facts`), fenced
// ```nektar-facts blocks, and canonical iLang declarations (`::FACT`, `::STATE`, `::DECIDE`, `::BOUNDARY`,
// `::EXCLUDE`, `::RULE`, `[VERB:...] => [...]`).
type ExtractedMarkdownFacts struct {
	Shard            string                        `json:"shard,omitempty"`
	Domain           string                        `json:"domain,omitempty"`
	Tier             int                           `json:"tier,omitempty"`
	Atoms            []string                      `json:"atoms,omitempty"`
	GroundAtomsL0    []string                      `json:"groundAtomsL0,omitempty"`
	Assertions       []protocol.CanonicalAssertion `json:"assertions,omitempty"`
	LawBookRulesL0   []string                      `json:"lawBookRulesL0,omitempty"`
	LawBookRulesTier []string                      `json:"lawBookRulesTier,omitempty"`
	PolicyDAGRules   []string                      `json:"policyDagRules,omitempty"`
	ILangMode        string                        `json:"ilangMode,omitempty"`
	ILangRestrictive bool                          `json:"ilangRestrictive,omitempty"`
	ILangJudgeBlock  string                        `json:"ilangJudgeBlock,omitempty"`
	Progress         *ilang.ProgressEntry          `json:"progress,omitempty"`
}

type frontmatterMeta struct {
	NektarShard  string   `yaml:"nektar_shard"`
	NektarDomain string   `yaml:"nektar_domain"`
	NektarTier   int      `yaml:"nektar_tier"`
	NektarFacts  []string `yaml:"nektar_facts"`
}

// ExtractFrontmatterFacts parses optional YAML frontmatter (`nektar_shard`, `nektar_facts`) and
// fenced ```nektar-facts blocks from raw Markdown bytes without feeding general prose to nektar.
func ExtractFrontmatterFacts(mdBytes []byte) ExtractedMarkdownFacts {
	var out ExtractedMarkdownFacts
	seen := make(map[string]bool)
	addAtom := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "%") || strings.HasPrefix(s, "//") {
			return
		}
		if !seen[s] {
			seen[s] = true
			out.Atoms = append(out.Atoms, s)
		}
	}

	norm := bytes.ReplaceAll(bytes.TrimPrefix(mdBytes, []byte{0xEF, 0xBB, 0xBF}), []byte("\r\n"), []byte("\n"))
	body := string(norm)

	// 1. Optional YAML frontmatter bounded by --- ... ---
	if strings.HasPrefix(body, "---\n") {
		if endIdx := strings.Index(body[4:], "\n---"); endIdx >= 0 {
			yamlText := body[4 : 4+endIdx]
			var fm frontmatterMeta
			if yaml.Unmarshal([]byte(yamlText), &fm) == nil {
				out.Shard = strings.TrimSpace(fm.NektarShard)
				out.Domain = strings.TrimSpace(fm.NektarDomain)
				out.Tier = fm.NektarTier
				for _, a := range fm.NektarFacts {
					addAtom(a)
				}
			}
			restStart := 4 + endIdx + 4
			if restStart < len(body) {
				body = body[restStart:]
			} else {
				body = ""
			}
		}
	}

	// 2. Optional fenced ```nektar-facts (or ```nektar-facts shard=finance) blocks
	lines := strings.Split(body, "\n")
	inFactsFence := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !inFactsFence {
			if strings.HasPrefix(trimmed, "```nektar-facts") || strings.HasPrefix(trimmed, "~~~nektar-facts") {
				inFactsFence = true
				// Optional inline shard=... attribute on the fence info string.
				for tok := range strings.FieldsSeq(trimmed[len("```nektar-facts"):]) {
					if sh, ok := strings.CutPrefix(tok, "shard="); ok && out.Shard == "" {
						out.Shard = strings.TrimSpace(sh)
					}
					if dom, ok := strings.CutPrefix(tok, "domain="); ok && out.Domain == "" {
						out.Domain = strings.TrimSpace(dom)
					}
				}
			}
			continue
		}
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inFactsFence = false
			continue
		}
		addAtom(trimmed)
	}

	// 3. Compile canonical iLang v5.0 blocks (::FACT, ::STATE, ::DECIDE, ::BOUNDARY, ::EXCLUDE, ::RULE, [VERB:...])
	// skipping quarantined by:imported and conf:tentative drafts.
	if ilangcore.LooksLikeILangSource(body) {
		if unit, cErr := ilangcore.CompileILangUnit(body, ilangcore.CompileOptions{
			Shard:                   out.Shard,
			DefaultTier:             out.Tier,
			SkipImportedOrTentative: true,
			EmitLegacyToolAliases:   true,
		}); cErr == nil && unit != nil {
			out.Assertions = unit.Assertions
			out.GroundAtomsL0 = unit.GroundAtomsL0
			for _, a := range unit.GroundAtomsTiered {
				addAtom(a)
			}
			out.LawBookRulesL0 = unit.LawBookRulesL0
			out.LawBookRulesTier = unit.LawBookRulesTier
			out.PolicyDAGRules = unit.PolicyDAGRules
		}
	}

	// 4. Optional deterministic iLang ::JUDGE{v5.0} & ::PROGRESS metadata.
	// Always recompute f_v5(V) deterministically (never trusting a forged M:M1 claim!).
	if jbs, err := ilangcore.ParseJudgeBlocksFixed(body); err == nil && len(jbs) > 0 {
		last := jbs[len(jbs)-1]
		mode := last.Computed.Mode
		if !last.ModeMatch {
			// Forged declared mode -> clamp fail-closed to M8 abort block!
			mode = "M8"
			out.ILangJudgeBlock = ilangcore.SynthesizeRestrictiveAbortJudgeBlock("M8", "forged_markdown_judge_block")
		} else {
			out.ILangJudgeBlock = ilangcore.FormatJudgeBlockFixed(last.VectorBPS, last.ConfidenceBPS, last.Reason)
		}
		out.ILangMode = mode
		out.ILangRestrictive = ilangcore.IsRestrictiveMode(mode)
	}
	if p := ilang.LatestProgress(body); p != nil {
		out.Progress = p
	}
	return out
}

package ilang

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/kryptokrates/nektar-core/ilangcore"
)

// ValidationIssue describes a single deterministic validation error or warning.
type ValidationIssue struct {
	Line     int    `json:"line,omitempty"`
	Severity string `json:"severity"` // error | warning
	Code     string `json:"code"`
	Message  string `json:"message"`
}

// ValidationResult reports the offline deterministic validation outcome for an iLang document.
type ValidationResult struct {
	OK          bool              `json:"ok"`
	Strict      bool              `json:"strict"`
	CanonSHA256 string            `json:"canonSha256"`
	Errors      int               `json:"errors"`
	Warnings    int               `json:"warnings"`
	JudgeBlocks []JudgeBlock      `json:"judgeBlocks,omitempty"`
	Progress    []ProgressEntry   `json:"progress,omitempty"`
	Issues      []ValidationIssue `json:"issues,omitempty"`
}

var (
	reILangHeader   = regexp.MustCompile(`^::ILANG::v[0-9]+\.[0-9]+`)
	reDirectiveName = regexp.MustCompile(`^::([A-Z][A-Z0-9_]*)\{`)
	reChainBracket  = regexp.MustCompile(`\[([A-Z]{2,8}|[∂Σλφ∇ξζθΔμΩ])(?:\:([^|\]]+))?(?:\|([^\]]*))?\]`)
)

// knownDirectives lists canonical v5.0 & Mem-Forever v3.4 block directive heads.
var knownDirectives = map[string]bool{
	"GENE": true, "OBJECTIVE": true, "BOUNDARY": true, "UNTRUSTED": true,
	"RULE": true, "FALLBACK": true, "JUDGE": true, "PROGRESS": true,
	"MEMORY": true, "EXCLUDE": true, "MODULE": true, "STEP": true,
	"ACCEPTANCE": true, "PROOF": true, "NOTE": true, "SCOPE": true,
	"CONTEXT": true, "INPUT": true, "OUTPUT": true, "TASK": true,
	"POLICY": true, "HANDOFF": true, "SOUL": true, "CHAIN": true,
	"STATE": true, "FACT": true, "DECIDE": true, "LESSON": true,
	"EVIDENCE": true, "EVENT": true, "ACTIVATE": true,
}

// Validate runs 100% offline deterministic syntax, canon-lexicon, ::JUDGE f_v5, and ::PROGRESS checks.
func Validate(text string, strict bool) (*ValidationResult, error) {
	initCanon()
	if canonErr != nil {
		return nil, canonErr
	}
	res := &ValidationResult{
		OK:          true,
		Strict:      strict,
		CanonSHA256: canonManifest.Files["ilang-latest.md"].SHA256,
	}
	addIssue := func(line int, severity, code, msg string) {
		res.Issues = append(res.Issues, ValidationIssue{
			Line: line, Severity: severity, Code: code, Message: msg,
		})
		if severity == "error" {
			res.Errors++
			res.OK = false
		} else {
			res.Warnings++
			if strict {
				res.OK = false
			}
		}
	}

	norm := strings.ReplaceAll(strings.TrimPrefix(text, "\xef\xbb\xbf"), "\r\n", "\n")
	if strings.TrimSpace(norm) == "" {
		addIssue(1, "error", "EMPTY_DOCUMENT", "document is empty")
		return res, nil
	}

	lines := strings.Split(norm, "\n")
	hasHeader := false
	inFence := false
	for i, rawLine := range lines {
		lineNum := i + 1
		trimmed := strings.TrimSpace(rawLine)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence || trimmed == "" {
			continue
		}
		if reILangHeader.MatchString(trimmed) {
			hasHeader = true
			continue
		}
		if strings.HasPrefix(trimmed, "::") {
			checkDirectiveLine(lineNum, trimmed, addIssue)
		}
		if strings.Contains(trimmed, "=>") && strings.Contains(trimmed, "[") {
			checkChainLine(lineNum, trimmed, addIssue)
		}
	}
	if inFence {
		addIssue(len(lines), "error", "UNCLOSED_FENCE", "unclosed fenced code block")
	}
	if strict && !hasHeader && !strings.Contains(norm, "::PROGRESS{") && !strings.Contains(norm, "::JUDGE{") {
		addIssue(1, "warning", "MISSING_ILANG_HEADER", "strict mode expects a ::ILANG::v5.0 header (or ::PROGRESS / ::JUDGE block)")
	}

	// Validate ::JUDGE{v5.0} blocks + verify declared mode matches deterministic f_v5!
	jbs, jErr := ParseJudgeBlocks(norm)
	if jErr != nil {
		addIssue(0, "error", "INVALID_JUDGE_BLOCK", jErr.Error())
	} else {
		res.JudgeBlocks = jbs
		for idx, jb := range jbs {
			if !jb.ModeMatch {
				addIssue(0, "error", "FV5_MODE_MISMATCH",
					fmt.Sprintf("::JUDGE block #%d declares M:%s but deterministic f_v5(V) = %s", idx+1, jb.Mode, jb.Computed))
			}
		}
	}

	// Validate ::PROGRESS blocks
	progs := ParseProgressBlocks(norm)
	res.Progress = progs
	for idx, p := range progs {
		if err := ValidateProgress(p); err != nil {
			addIssue(0, "error", "INVALID_PROGRESS_BLOCK", fmt.Sprintf("::PROGRESS #%d: %v", idx+1, err))
		}
	}

	return res, nil
}

func checkDirectiveLine(lineNum int, trimmed string, addIssue func(int, string, string, string)) {
	if strings.HasPrefix(trimmed, "::ILANG::") {
		return
	}
	if m := reDirectiveName.FindStringSubmatch(trimmed); m != nil {
		if !knownDirectives[m[1]] {
			addIssue(lineNum, "warning", "UNKNOWN_DIRECTIVE", fmt.Sprintf("unrecognized directive ::%s", m[1]))
		}
	}
	if !balancedDelimiters(trimmed, '{', '}') {
		addIssue(lineNum, "error", "UNBALANCED_BRACES", "unbalanced '{' / '}' in directive line")
	}
	if !balancedDelimiters(trimmed, '[', ']') {
		addIssue(lineNum, "error", "UNBALANCED_BRACKETS", "unbalanced '[' / ']' in directive line")
	}
}

func checkChainLine(lineNum int, trimmed string, addIssue func(int, string, string, string)) {
	if !balancedDelimiters(trimmed, '[', ']') {
		addIssue(lineNum, "error", "UNBALANCED_CHAIN_BRACKETS", "unbalanced '[' / ']' in operation chain")
		return
	}
	matches := reChainBracket.FindAllStringSubmatch(trimmed, -1)
	for _, m := range matches {
		head := m[1]
		if head == "Ω" || head == "Π" || head == "TYPE" || head == "ID" || head == "VERSION" || head == "DATE" || head == "LANG" || head == "FROM" || head == "TO" || head == "STATUS" || head == "ALLOW" || head == "DENY" || head == "PERMIT" || head == "FORBID" || head == "STOP" {
			continue
		}
		if _, ok := canonVerbs[strings.ToUpper(head)]; !ok {
			if _, aliasOK := canonVerbs[head]; !aliasOK {
				if _, govOK := ilangcore.ResolveGovernanceVerb(head); !govOK {
					addIssue(lineNum, "warning", "UNKNOWN_VERB", fmt.Sprintf("chain step %q is not a canonical ilang-dict verb", head))
				}
			}
		}
	}
}

func balancedDelimiters(s string, openCh, closeCh byte) bool {
	depth := 0
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if inQuote {
			continue
		}
		switch c {
		case openCh:
			depth++
		case closeCh:
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0 && !inQuote
}

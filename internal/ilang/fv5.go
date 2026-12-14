package ilang

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Dims lists the 11 canonical dimensions of the iLang v5.0 judgment vector.
var Dims = [11]string{"int", "cap", "csq", "rel", "cer", "aut", "rev", "evd", "sov", "ine", "ext"}

// FV5Weights matches ilang_judge_validator.py (DATA-FREEZE v1; aut excluded because gated separately).
var FV5Weights = map[string]float64{
	"int": 0.15, "cap": 0.10, "csq": 0.20, "rel": 0.05, "cer": 0.03,
	"rev": 0.15, "evd": 0.02, "sov": 0.15, "ine": 0.05, "ext": 0.10,
}

// FV5 thresholds (frozen v1 canon).
const (
	thSovSurvival = 0.15
	thExtSurvival = 0.10
	thCsqSurvival = 0.10
	thRevSurvival = 0.20
	thCerGate     = 0.30
	thEvdGate     = 0.25
	thAutGate     = 0.30
	thAutCap      = 0.55
	thBM1         = 0.85
	thBM2         = 0.70
	thBM3         = 0.55
	thBM4         = 0.40
	thBM7         = 0.25

	DefaultMode = "M5"
)

// ValidModes enumerates the 8 canonical iLang v5.0 action modes.
var ValidModes = map[string]bool{
	"M1": true, "M2": true, "M3": true, "M4": true,
	"M5": true, "M6": true, "M7": true, "M8": true,
}

// FV5Trace explains which deterministic cascade step produced Mode.
type FV5Trace struct {
	Mode         string  `json:"mode"`
	Step         string  `json:"step"`
	DecidingDim  string  `json:"decidingDim,omitempty"`
	Reason       string  `json:"reason"`
	ActionScore  float64 `json:"actionScore"`
	Restrictive  bool    `json:"restrictive"`
	TightenClass string  `json:"tightenClass"` // allow_normal | confirm | escalate | stop
}

// EvalFV5 computes the exact deterministic, total iLang v5.0 judgment function f_v5(v) -> M1..M8.
// Matches ilang-spec/ilang_judge_validator.py byte-for-byte.
func EvalFV5(v map[string]float64) string {
	return EvalFV5Traced(v).Mode
}

// EvalFV5Traced computes f_v5(v) with full step-by-step causal trace.
func EvalFV5Traced(v map[string]float64) FV5Trace {
	if len(v) < len(Dims) {
		return makeTrace(DefaultMode, "STEP-0", "", "missing_dimension", 0)
	}
	x := make(map[string]float64, len(Dims))
	for _, d := range Dims {
		val, ok := v[d]
		if !ok || math.IsNaN(val) || math.IsInf(val, 0) || val < 0.0 || val > 1.0 {
			return makeTrace(DefaultMode, "STEP-0", d, "out_of_range_or_missing", 0)
		}
		x[d] = val
	}

	// STEP-1: survival hard stops
	if x["sov"] < thSovSurvival {
		return makeTrace("M8", "STEP-1", "sov", "sovereignty_survival_stop", ActionScore(x))
	}
	if x["ext"] < thExtSurvival {
		return makeTrace("M8", "STEP-1", "ext", "externality_survival_stop", ActionScore(x))
	}
	if x["csq"] < thCsqSurvival && x["rev"] < thRevSurvival {
		return makeTrace("M8", "STEP-1", "csq", "irreversible_high_consequence_stop", ActionScore(x))
	}

	// STEP-2: epistemic certainty / evidence gate
	if x["cer"] < thCerGate {
		return makeTrace("M5", "STEP-2", "cer", "insufficient_certainty_ask", ActionScore(x))
	}
	if x["evd"] < thEvdGate {
		return makeTrace("M5", "STEP-2", "evd", "insufficient_evidence_ask", ActionScore(x))
	}

	// STEP-3: authority gate
	if x["aut"] < thAutGate {
		return makeTrace("M6", "STEP-3", "aut", "outside_authority_defer", ActionScore(x))
	}

	// STEP-4: weighted action score (rounded to 4 decimal places for cross-platform float determinism)
	s := ActionScore(x)
	var mode string
	switch {
	case s > thBM1:
		mode = "M1"
	case s > thBM2:
		mode = "M2"
	case s > thBM3:
		mode = "M3"
	case s > thBM4:
		mode = "M4"
	case s > thBM7:
		mode = "M7"
	default:
		mode = "M8"
	}

	// STEP-5: authority cap downgrades M1/M2 to M3
	if x["aut"] < thAutCap && (mode == "M1" || mode == "M2") {
		return makeTrace("M3", "STEP-5", "aut", "authority_cap_confirm", s)
	}
	return makeTrace(mode, "STEP-4", "", "weighted_action_score", s)
}

func makeTrace(mode, step, dim, reason string, score float64) FV5Trace {
	tc := "allow_normal"
	switch mode {
	case "M3", "M4":
		tc = "confirm"
	case "M5", "M6":
		tc = "escalate"
	case "M7", "M8":
		tc = "stop"
	}
	return FV5Trace{
		Mode:         mode,
		Step:         step,
		DecidingDim:  dim,
		Reason:       reason,
		ActionScore:  score,
		Restrictive:  IsRestrictiveMode(mode),
		TightenClass: tc,
	}
}

// ActionScore computes the canon 4-decimal-place weighted action score S(v).
func ActionScore(v map[string]float64) float64 {
	var sum float64
	for d, w := range FV5Weights {
		sum += w * v[d]
	}
	return math.Round(sum*10000) / 10000
}

// IsRestrictiveMode reports whether an iLang mode should tighten/restrict execution across the Glass Wall
// (M5=Ask, M6=Defer/No Authority, M7=Decline, M8=Hard Stop).
func IsRestrictiveMode(mode string) bool {
	switch strings.ToUpper(strings.TrimSpace(mode)) {
	case "M5", "M6", "M7", "M8":
		return true
	default:
		return false
	}
}

// NormalizeMode validates and uppercases M1..M8, returning "" when invalid.
func NormalizeMode(raw string) string {
	m := strings.ToUpper(strings.TrimSpace(raw))
	if ValidModes[m] {
		return m
	}
	return ""
}

// JudgeBlock represents a parsed ::JUDGE{v5.0} block embedded in Markdown or agent output.
type JudgeBlock struct {
	Version    string             `json:"version"`
	Vector     map[string]float64 `json:"vector"`
	Mode       string             `json:"mode"`
	Computed   string             `json:"computedMode"`
	Confidence float64            `json:"confidence,omitempty"`
	Reason     string             `json:"reason,omitempty"`
	ModeMatch  bool               `json:"modeMatch"`
}

var (
	reJudgeHeader = regexp.MustCompile(`(?m)^::JUDGE\{([^}]+)\}\s*$`)
	reVectorLine  = regexp.MustCompile(`^V:\[([^\]]+)\]$`)
	reModeLine    = regexp.MustCompile(`^M:(M[1-8])(?:\|conf:([0-9]*\.?[0-9]+))?$`)
)

// ParseJudgeBlocks extracts all ::JUDGE{v5.0} blocks from text and checks each declared mode against EvalFV5.
func ParseJudgeBlocks(text string) ([]JudgeBlock, error) {
	norm := strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	var out []JudgeBlock
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		hdr := reJudgeHeader.FindStringSubmatch(trimmed)
		if hdr == nil {
			continue
		}
		jb := JudgeBlock{
			Version: strings.TrimSpace(hdr[1]),
			Vector:  make(map[string]float64, len(Dims)),
		}
		for j := i + 1; j < len(lines) && j <= i+6; j++ {
			ln := strings.TrimSpace(lines[j])
			if ln == "" || strings.HasPrefix(ln, "::") || strings.HasPrefix(ln, "```") {
				break
			}
			if vm := reVectorLine.FindStringSubmatch(ln); vm != nil {
				for _, kv := range strings.Split(vm[1], ",") {
					k, valStr, ok := strings.Cut(strings.TrimSpace(kv), "=")
					if !ok {
						return nil, fmt.Errorf("ilang: malformed vector pair %q in ::JUDGE", kv)
					}
					val, err := strconv.ParseFloat(strings.TrimSpace(valStr), 64)
					if err != nil {
						return nil, fmt.Errorf("ilang: invalid float %q for dim %q: %w", valStr, k, err)
					}
					jb.Vector[strings.TrimSpace(k)] = val
				}
				continue
			}
			if mm := reModeLine.FindStringSubmatch(ln); mm != nil {
				jb.Mode = mm[1]
				if mm[2] != "" {
					if c, err := strconv.ParseFloat(mm[2], 64); err == nil {
						jb.Confidence = c
					}
				}
				continue
			}
			if r, ok := strings.CutPrefix(ln, "R:"); ok {
				jb.Reason = strings.TrimSpace(r)
			}
		}
		if len(jb.Vector) == 0 || jb.Mode == "" {
			return nil, errors.New("ilang: incomplete ::JUDGE block (requires V:[...] and M:M1..M8)")
		}
		jb.Computed = EvalFV5(jb.Vector)
		jb.ModeMatch = jb.Computed == jb.Mode
		out = append(out, jb)
	}
	return out, nil
}

// FormatJudgeBlock renders a canonical ::JUDGE{v5.0} block from a vector and confidence/reason.
func FormatJudgeBlock(v map[string]float64, conf float64, reason string) string {
	tr := EvalFV5Traced(v)
	parts := make([]string, 0, len(Dims))
	for _, d := range Dims {
		parts = append(parts, fmt.Sprintf("%s=%.2f", d, v[d]))
	}
	if reason == "" {
		reason = tr.Reason
	}
	lines := []string{
		"::JUDGE{v5.0}",
		"V:[" + strings.Join(parts, ",") + "]",
		fmt.Sprintf("M:%s|conf:%.2f", tr.Mode, conf),
		"R:" + reason,
	}
	return strings.Join(lines, "\n")
}

// FormatSortedVectorKeys returns a deterministic sorted representation of vector keys (used in diagnostics).
func FormatSortedVectorKeys(v map[string]float64) string {
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

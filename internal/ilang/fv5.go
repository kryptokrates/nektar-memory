package ilang

import (
	"math"
	"sort"
	"strings"

	"github.com/kryptokrates/nektar-core/ilangcore"
)

// Dims lists the 11 canonical dimensions of the iLang v5.0 judgment vector (delegated to nektar-core/ilangcore).
var Dims = ilangcore.Dims

// FV5Weights exposes the float64 view of ilangcore.FV5WeightsBPS for backward compatibility.
var FV5Weights = map[string]float64{
	"int": 0.15, "cap": 0.10, "csq": 0.20, "rel": 0.05, "cer": 0.03,
	"rev": 0.15, "evd": 0.02, "sov": 0.15, "ine": 0.05, "ext": 0.10,
}

const DefaultMode = ilangcore.DefaultMode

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

func floatMapToBPS(v map[string]float64) (map[string]int64, string, bool) {
	if len(v) < len(Dims) {
		return nil, "", false
	}
	bps := make(map[string]int64, len(Dims))
	for _, d := range Dims {
		val, ok := v[d]
		if !ok || math.IsNaN(val) || math.IsInf(val, 0) || val < 0.0 || val > 1.0 {
			return nil, d, false
		}
		bps[d] = int64(math.Round(val * 10000))
	}
	return bps, "", true
}

// EvalFV5 computes the deterministic, total iLang v5.0 judgment function f_v5(v) -> M1..M8
// by delegating directly to the shared integer fixed-point evaluator in nektar-core/ilangcore.
func EvalFV5(v map[string]float64) string {
	return EvalFV5Traced(v).Mode
}

// EvalFV5Traced computes f_v5(v) with full step-by-step causal trace via ilangcore.EvalFV5BPSMap.
func EvalFV5Traced(v map[string]float64) FV5Trace {
	if len(v) < len(Dims) {
		return FV5Trace{
			Mode:         DefaultMode,
			Step:         "STEP-0",
			Reason:       "missing_dimension",
			Restrictive:  true,
			TightenClass: "escalate",
		}
	}
	bps, badDim, ok := floatMapToBPS(v)
	if !ok {
		return FV5Trace{
			Mode:         DefaultMode,
			Step:         "STEP-0",
			DecidingDim:  badDim,
			Reason:       "out_of_range_or_missing",
			Restrictive:  true,
			TightenClass: "escalate",
		}
	}
	verdict := ilangcore.EvalFV5BPSMap(bps)
	return FV5Trace{
		Mode:         verdict.Mode,
		Step:         verdict.Step,
		DecidingDim:  verdict.DecidingDim,
		Reason:       verdict.Reason,
		ActionScore:  float64(verdict.ActionScoreBPS) / 10000.0,
		Restrictive:  verdict.Restrictive,
		TightenClass: verdict.TightenClass,
	}
}

// ActionScore computes the canon 4-decimal-place weighted action score S(v) via fixed-point basis points.
func ActionScore(v map[string]float64) float64 {
	var fv ilangcore.FixedVector
	for i, d := range Dims {
		val := v[d]
		if !math.IsNaN(val) && !math.IsInf(val, 0) && val >= 0 && val <= 1 {
			fv[i] = int64(math.Round(val * 10000))
		}
	}
	return float64(ilangcore.ActionScoreFixed(fv)) / 10000.0
}

// IsRestrictiveMode delegates to ilangcore.IsRestrictiveMode (M5..M8).
func IsRestrictiveMode(mode string) bool {
	return ilangcore.IsRestrictiveMode(mode)
}

// NormalizeMode delegates to ilangcore.NormalizeMode.
func NormalizeMode(raw string) string {
	return ilangcore.NormalizeMode(raw)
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

// ParseJudgeBlocks extracts all ::JUDGE{v5.0} blocks via ilangcore.ParseJudgeBlocksFixed (zero float64 parser).
func ParseJudgeBlocks(text string) ([]JudgeBlock, error) {
	fixedBlocks, err := ilangcore.ParseJudgeBlocksFixed(text)
	if err != nil {
		return nil, err
	}
	out := make([]JudgeBlock, 0, len(fixedBlocks))
	for _, fb := range fixedBlocks {
		vec := make(map[string]float64, len(fb.VectorBPS))
		for k, bps := range fb.VectorBPS {
			vec[k] = float64(bps) / 10000.0
		}
		jb := JudgeBlock{
			Version:   fb.Version,
			Vector:    vec,
			Mode:      fb.DeclaredMode,
			Computed:  fb.Computed.Mode,
			Reason:    fb.Reason,
			ModeMatch: fb.ModeMatch,
		}
		if fb.HasConfidence {
			jb.Confidence = float64(fb.ConfidenceBPS) / 10000.0
		}
		out = append(out, jb)
	}
	return out, nil
}

// FormatJudgeBlock renders a canonical ::JUDGE{v5.0} block via ilangcore.FormatJudgeBlockFixed.
func FormatJudgeBlock(v map[string]float64, conf float64, reason string) string {
	bps := make(map[string]int64, len(Dims))
	for _, d := range Dims {
		val := v[d]
		if !math.IsNaN(val) && !math.IsInf(val, 0) {
			bps[d] = int64(math.Round(val * 10000))
		}
	}
	confBPS := int64(math.Round(conf * 10000))
	return ilangcore.FormatJudgeBlockFixed(bps, confBPS, reason)
}

// FormatSortedVectorKeys returns a deterministic sorted representation of vector keys.
func FormatSortedVectorKeys(v map[string]float64) string {
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

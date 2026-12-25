package service

import (
	"context"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
)

// RememberRefineArg describes a typed refinement edge attached to a new fragment write.
type RememberRefineArg struct {
	Kind        string `json:"kind,omitempty"`
	TargetSpace string `json:"targetSpace,omitempty"`
	TargetShard string `json:"targetShard,omitempty"`
	TargetSeq   int64  `json:"targetSeq"`
	Reason      string `json:"reason,omitempty"`
}

func firstNonEmptyRefineStr(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

// ResolveRememberRefineEdges converts external refine arguments into Fragment DAG RefinementEdges.
func ResolveRememberRefineEdges(_ context.Context, app *App, defaultSpace string, raw []RememberRefineArg) []core.RefinementEdge {
	if len(raw) == 0 {
		return nil
	}
	out := make([]core.RefinementEdge, 0, len(raw))
	for _, r := range raw {
		if r.TargetSeq <= 0 {
			continue
		}
		ts := firstNonEmptyRefineStr(r.TargetSpace, r.TargetShard, defaultSpace)
		kind := core.RefinementKind(strings.ToLower(strings.TrimSpace(r.Kind)))
		if !core.ValidRefinementKind(kind) {
			kind = core.RefinementRefines
		}
		edge := core.RefinementEdge{
			Kind:        kind,
			TargetShard: ts,
			TargetSeq:   r.TargetSeq,
			Reason:      strings.TrimSpace(r.Reason),
		}
		if app != nil && app.DB != nil {
			if rec, err := app.DB.GetFragment(ts, r.TargetSeq); err == nil && rec.Seq > 0 {
				edge.TargetHDP = rec.HDP
				edge.TargetLeaf = rec.Leaf
			}
		}
		out = append(out, edge)
	}
	return out
}

// NormalizeMergeStrategy canonicalizes branch merge strategy aliases.
func NormalizeMergeStrategy(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "ours", "keep_ours", "keep-ours", "target":
		return "ours"
	case "theirs", "keep_theirs", "keep-theirs", "incoming", "source":
		return "theirs"
	default:
		return strings.TrimSpace(raw)
	}
}

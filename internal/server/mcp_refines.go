package server

import (
	"context"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

type rememberRefineArg struct {
	Kind        string `json:"kind,omitempty"`
	TargetSpace string `json:"targetSpace,omitempty"`
	TargetShard string `json:"targetShard,omitempty"`
	TargetSeq   int64  `json:"targetSeq"`
	Reason      string `json:"reason,omitempty"`
}

func resolveRememberRefineEdges(_ context.Context, app *service.App, defaultSpace string, raw []rememberRefineArg) []core.RefinementEdge {
	if len(raw) == 0 {
		return nil
	}
	out := make([]core.RefinementEdge, 0, len(raw))
	for _, r := range raw {
		if r.TargetSeq <= 0 {
			continue
		}
		ts := firstNonEmptyMCP(r.TargetSpace, r.TargetShard, defaultSpace)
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

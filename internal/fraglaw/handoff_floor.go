package fraglaw

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
)

const handoffSeqFloorKind = "handoff-seq-floor"

// ReadHandoffSeqFloor replays the monotonic anti-replay floor for signed ::PROGRESS blocks from __policies__.
func ReadHandoffSeqFloor(db *store.DB, space string) uint64 {
	if db == nil {
		return 0
	}
	sp := strings.ToLower(strings.TrimSpace(space))
	if sp == "" {
		sp = memengine.PersonalSpace
	}
	frags, err := db.ListFragments(memengine.PoliciesShard)
	if err != nil {
		return 0
	}
	var maxFloor uint64
	for _, f := range frags {
		var env struct {
			Kind   string `json:"kind"`
			Space  string `json:"space"`
			MinSeq uint64 `json:"minSeq"`
		}
		if json.Unmarshal(f.Data, &env) == nil && env.Kind == handoffSeqFloorKind && env.Space == sp && env.MinSeq > maxFloor {
			maxFloor = env.MinSeq
		}
	}
	return maxFloor
}

// CommitHandoffSeqFloor appends a signed handoff-seq-floor fragment to __policies__.
func CommitHandoffSeqFloor(ctx context.Context, eng *memengine.Service, space string, minSeq uint64) error {
	if eng == nil {
		return nil
	}
	_, _, err := eng.CommitSystemAuditRecord(ctx, memengine.PoliciesShard, handoffSeqFloorKind, map[string]any{
		"kind": handoffSeqFloorKind, "space": strings.ToLower(strings.TrimSpace(space)), "minSeq": minSeq,
	}, false)
	return err
}

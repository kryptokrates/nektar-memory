package spacesync

import (
	"context"
	"sort"
	"strings"

	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/materialize"
)

// SpaceCounts separates active human/agent notes from background tool-call traces for one Space.
type SpaceCounts struct {
	NoteCount  int `json:"noteCount"`
	TraceCount int `json:"traceCount"`
}

// SpaceNotesStats summarizes why a Space's readable notes may differ from raw fragment counts
// (e.g., tool traces, older superseded revisions, or notes sealed under a different wallet key).
type SpaceNotesStats struct {
	ActiveNotes        int      `json:"activeNotes"`
	ReadableNotes      int      `json:"readableNotes"`
	OtherWalletNotes   int      `json:"otherWalletNotes,omitempty"`
	OtherWalletSigners []string `json:"otherWalletSigners,omitempty"`
	TraceCount         int      `json:"traceCount,omitempty"`
	SupersededCount    int      `json:"supersededCount,omitempty"`
}

// ComputeAllSpaceCounts aggregates active note counts and tool-trace counts across all Spaces
// without decrypting or loading fragment payload blobs.
func ComputeAllSpaceCounts(ctx context.Context, db *store.DB) map[string]SpaceCounts {
	out := make(map[string]SpaceCounts)
	if db == nil {
		return out
	}
	rdb, unlock := db.ReadConn()
	defer unlock()

	rows, err := rdb.QueryContext(ctx,
		`SELECT shard,
		        CASE WHEN LOWER(COALESCE(record_class, '')) = 'trace' THEN 1 ELSE 0 END AS is_trace,
		        COUNT(*)
		   FROM fragments
		  WHERE forgotten = 0
		    AND COALESCE(class, '') NOT IN ('retraction', ?)
		  GROUP BY shard, is_trace`,
		materialize.DocSpineClass,
	)
	if err == nil {
		for rows.Next() {
			var shard string
			var isTrace, cnt int
			if rows.Scan(&shard, &isTrace, &cnt) == nil && shard != "" {
				c := out[shard]
				if isTrace == 1 {
					c.TraceCount += cnt
				} else {
					c.NoteCount += cnt
				}
				out[shard] = c
			}
		}
		_ = rows.Close()
	}

	// Subtract active non-trace notes that were superseded by newer revisions (via aorg_edges or legacy supersedes column).
	srows, sErr := rdb.QueryContext(ctx,
		`SELECT f.shard, COUNT(DISTINCT f.seq)
		   FROM fragments f
		  WHERE f.forgotten = 0
		    AND LOWER(COALESCE(f.record_class, '')) != 'trace'
		    AND COALESCE(f.class, '') NOT IN ('retraction', ?)
		    AND (
		      EXISTS (
		        SELECT 1 FROM aorg_edges e
		         WHERE e.kind = 'supersedes' AND e.to_shard = f.shard AND e.to_seq = f.seq
		      )
		      OR EXISTS (
		        SELECT 1 FROM fragments s
		         WHERE s.shard = f.shard AND s.forgotten = 0 AND s.supersedes = f.seq AND s.supersedes > 0
		      )
		    )
		  GROUP BY f.shard`,
		materialize.DocSpineClass,
	)
	if sErr == nil {
		for srows.Next() {
			var shard string
			var supCnt int
			if srows.Scan(&shard, &supCnt) == nil && shard != "" && supCnt > 0 {
				c := out[shard]
				c.NoteCount = max(c.NoteCount-supCnt, 0)
				out[shard] = c
			}
		}
		_ = srows.Close()
	}
	return out
}

// ComputeSpaceNotesStats computes honest breakdown statistics for one Space's note listing,
// explicitly detecting active notes encrypted under a different wallet/signer key so UIs
// can explain why those notes remain sealed instead of showing an unexplained empty list.
func ComputeSpaceNotesStats(
	ctx context.Context,
	eng *memengine.Service,
	db *store.DB,
	port *chain.Port,
	space string,
	readable []memengine.RecalledFragment,
) SpaceNotesStats {
	stats := SpaceNotesStats{
		ReadableNotes: len(readable),
	}
	if eng == nil || db == nil || strings.TrimSpace(space) == "" {
		return stats
	}
	frags, err := db.ListFragments(space)
	if err != nil {
		return stats
	}
	sup := eng.CollectSupersededSeqs(space)

	readableSeqs := make(map[int64]bool, len(readable))
	for _, r := range readable {
		readableSeqs[r.Seq] = true
	}

	activeSigner := ""
	if port != nil {
		if pub, pErr := port.SigningPubKeyHex(ctx); pErr == nil {
			activeSigner = strings.ToLower(strings.TrimSpace(pub))
		}
	}

	otherSigners := make(map[string]struct{})
	for _, f := range frags {
		if f.Forgotten || f.Class == "retraction" || f.Class == materialize.DocSpineClass {
			continue
		}
		if core.NormalizeRecordClass(f.RecordClass) == core.RecordClassTrace {
			stats.TraceCount++
			continue
		}
		if sup[f.Seq] > 0 {
			stats.SupersededCount++
			continue
		}
		stats.ActiveNotes++
		if readableSeqs[f.Seq] {
			continue
		}
		if short, ok := otherWalletSignerPrefix(f.Provenance, activeSigner); ok {
			stats.OtherWalletNotes++
			otherSigners[short] = struct{}{}
		}
	}
	if len(otherSigners) > 0 {
		stats.OtherWalletSigners = make([]string, 0, len(otherSigners))
		for s := range otherSigners {
			stats.OtherWalletSigners = append(stats.OtherWalletSigners, s)
		}
		sort.Strings(stats.OtherWalletSigners)
	}
	return stats
}

func otherWalletSignerPrefix(provenance []byte, activeSigner string) (string, bool) {
	if len(provenance) == 0 || activeSigner == "" {
		return "", false
	}
	prov, err := core.ParseProvenance(provenance)
	if err != nil {
		return "", false
	}
	sigPub := strings.ToLower(strings.TrimSpace(prov.SignerPub))
	if sigPub == "" || sigPub == activeSigner {
		return "", false
	}
	if len(sigPub) > 12 {
		sigPub = sigPub[:12]
	}
	return sigPub, true
}

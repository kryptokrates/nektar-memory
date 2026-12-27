package spacesync

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/materialize"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

// HygieneSummaryReport provides a 30-day operational health digest of local memory Spaces.
type HygieneSummaryReport struct {
	SpacesCount          int      `json:"spacesCount"`
	PublicNotes          int      `json:"publicNotes"`
	WorkingMemoryNotes   int      `json:"workingMemoryNotes"`
	LockedVaultNotes     int      `json:"lockedVaultNotes"`
	SupersededNotes      int      `json:"supersededNotes"`
	DriftedNotes         int      `json:"driftedNotes"`
	AgingUnverifiedNotes int      `json:"agingUnverifiedNotes"`
	ConflictBranches     []string `json:"conflictBranches,omitempty"`
	SettledAnchors       int      `json:"settledAnchors"`
	VaultAuditEvents     int      `json:"vaultAuditEvents"`
}

func isVerifiedOrOwnerWriter(ctx context.Context, idx *memindex.Index, clientID string, in memengine.RememberInput, fileAnchor string) bool {
	c := strings.ToLower(strings.TrimSpace(clientID))
	if c == "" || c == "owner" || c == "cli" || strings.HasPrefix(c, "session") {
		return true
	}
	cl := strings.ToLower(strings.TrimSpace(in.Class))
	if cl == "work_proof" || cl == "proof_card" || cl == "fix" {
		return true
	}
	if strings.Contains(in.Text, "nektarr1.") || strings.Contains(in.Text, "nektarp1.") {
		return true
	}
	if idx != nil && fileAnchor != "" {
		if root := idx.GetSpaceRepoRoot(ctx, in.Shard); root != "" {
			if st, err := os.Stat(filepath.Join(root, filepath.FromSlash(fileAnchor))); err == nil && !st.IsDir() {
				return true
			}
		}
	}
	return false
}

func extractUniqueFileAndSymbolAnchor(relPath, body string) (fileKey, symbolKey string, ok bool) {
	anchors := memindex.ExtractCodeAnchors(relPath, body)
	var files, syms []string
	var fileStem string
	for _, anc := range anchors {
		switch anc.Kind {
		case "file":
			files = append(files, anc.Key)
			base := path.Base(anc.Key)
			fileStem = strings.TrimSuffix(base, path.Ext(base))
		case "symbol":
			syms = append(syms, anc.Key)
		}
	}
	if len(files) != 1 {
		return "", "", false
	}
	var primarySym string
	for _, sym := range syms {
		if sym != fileStem {
			if primarySym != "" {
				return "", "", false
			}
			primarySym = sym
		}
	}
	if primarySym == "" {
		return "", "", false
	}
	return files[0], primarySym, true
}

func isProtectedPrimaryForAutoSupersede(
	ctx context.Context,
	db *store.DB,
	idx *memindex.Index,
	oldRec store.FragmentRecord,
	writers map[int64]string,
) bool {
	oldAuthor := fragstore.ResolveFragmentAuthor(oldRec, writers)
	basis, _, _ := idx.GetNoteEpistemicBasis(ctx, oldRec.Shard, oldRec.Seq)
	return basis == memindex.EpistemicOwnerAsserted ||
		fragstore.IsHumanAuthor(oldAuthor) ||
		fragstore.IsAuthorityFragment(ctx, db, oldRec.Shard, oldRec.Seq)
}

// AttachAutoSupersessionEdges links append-only AORG RefinementSupersedes edges before committing
// a verified/owner fix on the exact same (Space, singleFileAnchor, singleSymbolAnchor).
func AttachAutoSupersessionEdges(
	ctx context.Context,
	eng *memengine.Service,
	db *store.DB,
	idx *memindex.Index,
	clientID string,
	in *memengine.RememberInput,
) []int64 {
	if eng == nil || db == nil || idx == nil || in == nil {
		return nil
	}
	if in.Level >= memengine.LockedNoteLevel || in.Class == materialize.DocSpineClass || in.Class == "retraction" || len(in.Refines) > 0 {
		return nil
	}
	fileKey, symKey, ok := extractUniqueFileAndSymbolAnchor("", in.Text)
	if !ok || !isVerifiedOrOwnerWriter(ctx, idx, clientID, *in, fileKey) {
		return nil
	}

	rdb, unlock := db.ReadConn()
	rows, err := rdb.QueryContext(ctx,
		`SELECT a.seq
		   FROM memory_code_anchors a
		   JOIN memory_code_anchors b ON a.shard = b.shard AND a.seq = b.seq
		  WHERE a.shard = ? AND a.anchor_kind = 'file' AND a.anchor_key = ?
		    AND b.anchor_kind = 'symbol' AND b.anchor_key = ?`,
		in.Shard, fileKey, symKey,
	)
	var candidateSeqs []int64
	if err == nil {
		for rows.Next() {
			var seq int64
			if rows.Scan(&seq) == nil && seq > 0 {
				candidateSeqs = append(candidateSeqs, seq)
			}
		}
		_ = rows.Close()
	}
	unlock()
	if len(candidateSeqs) == 0 {
		return nil
	}

	supMap := eng.CollectSupersededSeqs(in.Shard)
	isHumanCaller := fragstore.IsHumanAuthor(clientID)
	var writers map[int64]string
	if !isHumanCaller {
		writers = idx.NoteWriters(ctx, in.Shard)
	}
	var superseded []int64
	for _, oldSeq := range candidateSeqs {
		if supMap[oldSeq] > 0 {
			continue
		}
		oldRec, gErr := db.GetFragment(in.Shard, oldSeq)
		if gErr != nil || oldRec.Seq == 0 || oldRec.Forgotten || oldRec.Level >= memengine.LockedNoteLevel {
			continue
		}
		if !isHumanCaller && isProtectedPrimaryForAutoSupersede(ctx, db, idx, oldRec, writers) {
			continue
		}
		plain, opened := eng.OpenLocalFragmentPreview(ctx, oldRec)
		if !opened {
			continue
		}
		oldFile, oldSym, oldUnique := extractUniqueFileAndSymbolAnchor("", plain)
		if !oldUnique || oldFile != fileKey || oldSym != symKey || strings.TrimSpace(plain) == strings.TrimSpace(in.Text) {
			continue
		}
		in.Refines = append(in.Refines, core.RefinementEdge{
			Kind:        core.RefinementSupersedes,
			TargetShard: in.Shard,
			TargetSeq:   oldSeq,
			TargetHDP:   oldRec.HDP,
			TargetLeaf:  oldRec.Leaf,
			Reason:      "auto-superseded older fix on " + fileKey + ":" + symKey,
		})
		superseded = append(superseded, oldSeq)
	}
	return superseded
}

// PruneSupersededFromIndex removes superseded fragment seqs from active FTS5 search while preserving immutable memengine history.
func PruneSupersededFromIndex(ctx context.Context, idx *memindex.Index, shard string, seqs []int64) {
	if idx == nil || len(seqs) == 0 {
		return
	}
	for _, seq := range seqs {
		_ = idx.DeleteFragment(ctx, shard, seq)
	}
}

func accumulateShardHygiene(
	ctx context.Context,
	eng *memengine.Service,
	db *store.DB,
	idx *memindex.Index,
	sh string,
	rep *HygieneSummaryReport,
) {
	sup := eng.CollectSupersededSeqs(sh)
	frags, _ := db.ListFragments(sh)
	for _, f := range frags {
		if f.Forgotten || core.NormalizeRecordClass(f.RecordClass) == core.RecordClassTrace || f.Class == "retraction" || f.Class == materialize.DocSpineClass {
			continue
		}
		if sup[f.Seq] > 0 {
			rep.SupersededNotes++
			continue
		}
		switch {
		case f.Level >= memengine.LockedNoteLevel:
			rep.LockedVaultNotes++
		case f.Level == 0 || f.Public:
			rep.PublicNotes++
		default:
			rep.WorkingMemoryNotes++
		}
		if idx != nil && f.Level < memengine.LockedNoteLevel {
			if st := idx.EvaluateNoteFreshness(ctx, sh, f.Seq, f.CreatedAt, ""); st.Status == memindex.FreshnessDrifted || st.Status == memindex.FreshnessStale {
				rep.DriftedNotes++
			}
		}
	}
	branches, _ := db.ListMemBranches(sh)
	for _, br := range branches {
		bn := strings.ToLower(strings.TrimSpace(br.Branch))
		if strings.HasPrefix(bn, "conflict/") || strings.HasPrefix(bn, "quarantine/") {
			rep.ConflictBranches = append(rep.ConflictBranches, sh+":"+br.Branch)
		}
	}
	anchors, _ := db.ListAnchors(sh)
	for _, anc := range anchors {
		if anc.Settled || anc.TxID != "" {
			rep.SettledAnchors++
		}
	}
}

// HygieneSummary computes active zone counts, drifted/aging notes, conflict branches, and audit totals.
func HygieneSummary(ctx context.Context, eng *memengine.Service, db *store.DB, idx *memindex.Index) (*HygieneSummaryReport, error) {
	rep := &HygieneSummaryReport{}
	if eng == nil || db == nil {
		return rep, nil
	}
	shards, err := eng.ListUserShards()
	if err != nil {
		return rep, err
	}
	rep.SpacesCount = len(shards)
	for _, sh := range shards {
		accumulateShardHygiene(ctx, eng, db, idx, sh, rep)
	}
	if idx != nil {
		rep.VaultAuditEvents = idx.CountVaultAuditEvents(ctx)
		cutoff := time.Now().Add(-7 * 24 * time.Hour).Unix()
		rdb, unlock := db.ReadConn()
		_ = rdb.QueryRowContext(ctx,
			`SELECT COUNT(1) FROM memory_epistemic_meta m
			   JOIN fragments f ON m.shard = f.shard AND m.seq = f.seq
			  WHERE m.basis = ? AND f.forgotten = 0 AND f.created_at > 0 AND f.created_at < ?`,
			memindex.EpistemicAgentUnverified, cutoff,
		).Scan(&rep.AgingUnverifiedNotes)
		unlock()
	}
	return rep, nil
}

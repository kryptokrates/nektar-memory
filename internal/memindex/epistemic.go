package memindex

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/epistemic"
)

// SupersedeResult summarizes an append-only supersession or refutation of an existing note.
type SupersedeResult struct {
	OK              bool   `json:"ok"`
	Space           string `json:"space"`
	OldSeq          int64  `json:"oldSeq"`
	SupersededBySeq int64  `json:"supersededBySeq"`
	Disposition     string `json:"disposition"` // "superseded" | "refuted"
	CommitHash      string `json:"commitHash,omitempty"`
}

// Epistemic evidence classes & canonical strata re-exported from nektar-core/epistemic (arXiv:2506.13246v1).
const (
	EpistemicGrounded        = epistemic.BasisGrounded
	EpistemicOwnerAsserted   = epistemic.BasisOwnerAsserted
	EpistemicAgentUnverified = epistemic.BasisAgentUnverified

	// DefaultUnverifiedAgentNoteTTL ages out uncorroborated agent claims after 14 days unless grounded or owner-confirmed.
	DefaultUnverifiedAgentNoteTTL = 14 * 24 * time.Hour

	StratumAll      = epistemic.StratumAll
	StratumPrimary  = epistemic.StratumPrimary
	StratumVerified = epistemic.StratumVerified
	StratumAgent    = epistemic.StratumAgent
)

// EpistemicRow holds stored epistemic provenance metadata for one fragment in a Space.
type EpistemicRow struct {
	Basis          string
	WriterClient   string
	CorroboratedAt int64
}

// NormalizeStratum delegates to epistemic.NormalizeStratum.
func NormalizeStratum(raw string) (string, error) {
	return epistemic.NormalizeStratum(raw)
}

// ClassifyFragmentStratum delegates to the single canonical epistemic.Resolve classifier.
func ClassifyFragmentStratum(basis, author, noteClass string, isAuthority bool) string {
	st, _ := epistemic.Resolve(epistemic.Input{
		StoredBasis: basis,
		Author:      author,
		NoteClass:   noteClass,
		IsAuthority: isAuthority,
	})
	return st
}

func (idx *Index) now() time.Time {
	if idx != nil && idx.NowFunc != nil {
		return idx.NowFunc()
	}
	return time.Now()
}

func containsEmbeddedReceiptToken(body string) bool {
	return strings.Contains(body, "nektarr1.") || strings.Contains(body, "nektarp1.")
}

// EpistemicClassifyInput bundles parameters for ClassifyAndRecordNoteBasis.
type EpistemicClassifyInput struct {
	Shard            string
	Seq              int64
	RelPath          string
	Body             string
	ClientID         string
	NoteClass        string
	Modality         *core.Modality
	Tainted          bool
	HasForeignOrigin bool
}

// ClassifyAndRecordNoteBasis inspects signed Modality, foreign packet ceiling, live file anchors,
// embedded receipts, and writer identity via core.ResolveEpistemic to cache the fragment's basis.
func (idx *Index) ClassifyAndRecordNoteBasis(ctx context.Context, in EpistemicClassifyInput) string {
	if idx == nil || idx.db == nil || in.Seq <= 0 || strings.TrimSpace(in.Shard) == "" {
		return EpistemicOwnerAsserted
	}
	hasGround := containsEmbeddedReceiptToken(in.Body) || idx.hasVerifiedDiskFileAnchor(ctx, in.Shard, in.Seq)
	_, basis := epistemic.Resolve(epistemic.Input{
		Modality:         in.Modality,
		Author:           in.ClientID,
		NoteClass:        in.NoteClass,
		Tainted:          in.Tainted,
		HasForeignOrigin: in.HasForeignOrigin,
		HasGroundProof:   hasGround,
	})
	_ = idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO memory_epistemic_meta(shard, seq, basis, writer_client, corroborated_at) VALUES (?, ?, ?, ?, 0)
			 ON CONFLICT(shard, seq) DO UPDATE SET basis = excluded.basis, writer_client = excluded.writer_client, corroborated_at = excluded.corroborated_at`,
			in.Shard, in.Seq, basis, strings.TrimSpace(in.ClientID),
		)
		return err
	})
	return basis
}

func (idx *Index) listNoteBaseAnchors(ctx context.Context, shard string, seq int64) (hasFile bool, bases []string) {
	rdb, unlock := idx.db.ReadConn()
	defer unlock()
	var n int
	_ = rdb.QueryRowContext(ctx,
		`SELECT COUNT(1) FROM memory_code_anchors WHERE shard = ? AND seq = ? AND anchor_kind = 'file' AND file_sha256 != ''`,
		shard, seq,
	).Scan(&n)
	if n > 0 {
		return true, nil
	}
	rows, err := rdb.QueryContext(ctx,
		`SELECT anchor_key FROM memory_code_anchors WHERE shard = ? AND seq = ? AND anchor_kind = 'base'`,
		shard, seq,
	)
	if err != nil {
		return false, nil
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var k string
		if rows.Scan(&k) == nil && strings.TrimSpace(k) != "" {
			bases = append(bases, strings.TrimSpace(k))
		}
	}
	if rows.Err() != nil {
		return false, nil
	}
	return false, bases
}

func (idx *Index) hasVerifiedDiskFileAnchor(ctx context.Context, shard string, seq int64) bool {
	hasFile, bases := idx.listNoteBaseAnchors(ctx, shard, seq)
	if hasFile {
		return true
	}
	if len(bases) == 0 {
		return false
	}
	root := idx.GetSpaceRepoRoot(ctx, shard)
	if root == "" {
		return false
	}
	for _, b := range bases {
		if st, sErr := os.Stat(filepath.Join(root, filepath.Base(b))); sErr == nil && !st.IsDir() {
			return true
		}
	}
	return false
}

// ConfirmNote upgrades an uncorroborated agent_unverified note to owner_asserted so it never ages out.
func (idx *Index) ConfirmNote(ctx context.Context, shard string, seq int64, actor string) error {
	if idx == nil || idx.db == nil || seq <= 0 || strings.TrimSpace(shard) == "" {
		return nil
	}
	ts := idx.now().Unix()
	return idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO memory_epistemic_meta(shard, seq, basis, writer_client, corroborated_at) VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(shard, seq) DO UPDATE SET basis = excluded.basis, writer_client = excluded.writer_client, corroborated_at = excluded.corroborated_at`,
			shard, seq, EpistemicOwnerAsserted, strings.TrimSpace(actor), ts,
		)
		return err
	})
}

// GetNoteEpistemicBasis returns the stored epistemic basis and corroboration timestamp for (shard, seq).
func (idx *Index) GetNoteEpistemicBasis(ctx context.Context, shard string, seq int64) (string, int64, bool) {
	if idx == nil || idx.db == nil || seq <= 0 || strings.TrimSpace(shard) == "" {
		return "", 0, false
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()
	var basis string
	var corr int64
	err := rdb.QueryRowContext(ctx,
		`SELECT basis, corroborated_at FROM memory_epistemic_meta WHERE shard = ? AND seq = ?`,
		shard, seq,
	).Scan(&basis, &corr)
	if err != nil || strings.TrimSpace(basis) == "" {
		return "", 0, false
	}
	return basis, corr, true
}

// LoadSpaceEpistemicMap loads all stored epistemic rows for shard in one query to avoid N+1 lookups.
func (idx *Index) LoadSpaceEpistemicMap(ctx context.Context, shard string) map[int64]EpistemicRow {
	out := make(map[int64]EpistemicRow)
	if idx == nil || idx.db == nil || strings.TrimSpace(shard) == "" {
		return out
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()
	rows, err := rdb.QueryContext(ctx,
		`SELECT seq, basis, writer_client, corroborated_at FROM memory_epistemic_meta WHERE shard = ?`,
		strings.TrimSpace(shard),
	)
	if err != nil {
		return out
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var seq int64
		var r EpistemicRow
		if rows.Scan(&seq, &r.Basis, &r.WriterClient, &r.CorroboratedAt) == nil && seq > 0 {
			out[seq] = r
		}
	}
	if rows.Err() != nil {
		return out
	}
	return out
}

// RecordExhaustiveSweepBatch records full-text exhaustive reads in one SQLite transaction.
func (idx *Index) RecordExhaustiveSweepBatch(ctx context.Context, client string, entries []AccessLogRecord) error {
	if idx == nil || idx.db == nil || len(entries) == 0 {
		return nil
	}
	nowUnix := idx.now().Unix()
	cl := strings.TrimSpace(client)
	if cl == "" {
		cl = "mcp"
	}
	return idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx,
			`INSERT INTO access_log(ts, client, op, shard, seq, tool, receipt) VALUES (?, ?, 'read_exhaustive', ?, ?, 'recall:exhaustive', ?)`)
		if err != nil {
			return err
		}
		defer func() { _ = stmt.Close() }()
		for _, e := range entries {
			ts := e.TimeUnix
			if ts <= 0 {
				ts = nowUnix
			}
			if _, err := stmt.ExecContext(ctx, ts, cl, e.Shard, e.Seq, e.Receipt); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx,
			`DELETE FROM access_log WHERE id NOT IN (SELECT id FROM access_log ORDER BY id DESC LIMIT ?)`,
			AccessLogCap)
		return err
	})
}

// LoadExhaustiveReadHDPs returns all HDP digests verified-read via mode=exhaustive in shard (`seq -> {hdpLower: true}`).
func (idx *Index) LoadExhaustiveReadHDPs(ctx context.Context, shard string) map[int64]map[string]bool {
	out := make(map[int64]map[string]bool)
	if idx == nil || idx.db == nil || strings.TrimSpace(shard) == "" {
		return out
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()
	rows, err := rdb.QueryContext(ctx,
		`SELECT seq, receipt FROM access_log WHERE shard = ? AND op = 'read_exhaustive' AND seq > 0`,
		strings.TrimSpace(shard),
	)
	if err != nil {
		return out
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var seq int64
		var rcpt string
		if rows.Scan(&seq, &rcpt) != nil || seq <= 0 {
			continue
		}
		hdp := strings.ToLower(strings.TrimSpace(rcpt))
		if idxSep := strings.LastIndex(hdp, "|hdp="); idxSep >= 0 {
			hdp = hdp[idxSep+5:]
		}
		if len(hdp) != 64 {
			continue
		}
		m := out[seq]
		if m == nil {
			m = make(map[string]bool, 1)
			out[seq] = m
		}
		m[hdp] = true
	}
	if rows.Err() != nil {
		return out
	}
	return out
}

func (idx *Index) evaluateAnchorlessEpistemicFreshness(ctx context.Context, shard string, seq, createdAtUnix int64) NoteFreshness {
	basis, corr, ok := idx.GetNoteEpistemicBasis(ctx, shard, seq)
	if !ok || basis != EpistemicAgentUnverified || corr > 0 {
		return NoteFreshness{Status: FreshnessTimeless}
	}
	if createdAtUnix > 0 {
		ageSec := idx.now().Unix() - createdAtUnix
		if ageSec >= int64(DefaultUnverifiedAgentNoteTTL.Seconds()) {
			return NoteFreshness{
				Status:         FreshnessUnverifiedAged,
				FreshnessBasis: "unverified_ttl_expired",
			}
		}
	}
	return NoteFreshness{
		Status:         FreshnessUnverified,
		FreshnessBasis: "agent_assertion_no_anchor",
	}
}

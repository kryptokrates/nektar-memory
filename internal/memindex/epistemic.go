package memindex

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"time"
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

// Epistemic evidence classes defending against Trusted-Agent Garbage Permanence (arXiv:2507.08844v1 §3.2).
const (
	EpistemicGrounded        = "grounded"         // backed by verified workspace file SHA-256, receipt token, or verified work proof
	EpistemicOwnerAsserted   = "owner_asserted"   // written or explicitly confirmed by the human owner (CLI / soul / confirm)
	EpistemicAgentUnverified = "agent_unverified" // uncorroborated AI-client claim lacking file hash or verification receipt

	// DefaultUnverifiedAgentNoteTTL ages out uncorroborated agent claims after 14 days unless grounded or owner-confirmed.
	DefaultUnverifiedAgentNoteTTL = 14 * 24 * time.Hour
)

func (idx *Index) now() time.Time {
	if idx != nil && idx.NowFunc != nil {
		return idx.NowFunc()
	}
	return time.Now()
}

func isOwnerOrSystemWriterClient(clientID, _, noteClass string) bool {
	c := strings.ToLower(strings.TrimSpace(clientID))
	if c == "" || c == "owner" || strings.HasPrefix(c, "owner:") || c == "human" || strings.HasPrefix(c, "human:") || c == "cli" || c == "share" {
		return true
	}
	cl := strings.ToLower(strings.TrimSpace(noteClass))
	return cl == "proof_card" || cl == "work_proof"
}

func containsEmbeddedReceiptToken(body string) bool {
	return strings.Contains(body, "nektarr1.") || strings.Contains(body, "nektarp1.")
}

// EpistemicClassifyInput bundles parameters for ClassifyAndRecordNoteBasis.
type EpistemicClassifyInput struct {
	Shard     string
	Seq       int64
	RelPath   string
	Body      string
	ClientID  string
	NoteClass string
}

// ClassifyAndRecordNoteBasis inspects stored live file anchors, embedded receipts, and writer identity
// to persist the deterministic epistemic basis for (shard, seq).
func (idx *Index) ClassifyAndRecordNoteBasis(ctx context.Context, in EpistemicClassifyInput) string {
	if idx == nil || idx.db == nil || in.Seq <= 0 || strings.TrimSpace(in.Shard) == "" {
		return EpistemicOwnerAsserted
	}
	basis := EpistemicAgentUnverified
	if isOwnerOrSystemWriterClient(in.ClientID, in.RelPath, in.NoteClass) {
		basis = EpistemicOwnerAsserted
	} else if containsEmbeddedReceiptToken(in.Body) || idx.hasVerifiedDiskFileAnchor(ctx, in.Shard, in.Seq) {
		basis = EpistemicGrounded
	}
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

package memindex

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
)

// Space visibility states. Absent row means SpaceActive.
const (
	SpaceActive   = "active"
	SpacePaused   = "paused"   // hidden from AI clients, visible to owner
	SpaceArchived = "archived" // hidden from AI clients and default owner views
)

// AccessLogCap bounds the local (never anchored) access log ring.
const AccessLogCap = 50_000

// AccessLogRecord records one read or write by a connected client or user.
type AccessLogRecord struct {
	ID       int64  `json:"id"`
	TimeUnix int64  `json:"ts"`
	Client   string `json:"client"`
	Op       string `json:"op"` // read | write | unseal | export
	Shard    string `json:"shard"`
	Seq      int64  `json:"seq,omitempty"`
	Tool     string `json:"tool,omitempty"`
	Receipt  string `json:"receipt,omitempty"`
}

// SearchHit represents one FTS5 or Hybrid RRF match in a Space.
type SearchHit struct {
	Shard   string         `json:"shard"`
	Seq     int64          `json:"seq"`
	Path    string         `json:"path,omitempty"`
	Rank    float64        `json:"rank"`
	Detail  string         `json:"detail,omitempty"`
	Signals []HybridSignal `json:"signals,omitempty"`
}

// Migration creates the pure-Go SQLite FTS5 keyword index, Space state, paused_notes, and access_log tables
// on the shared nektar-core/store.DB WAL pool without duplicating database connection management.
func Migration(tx *sql.Tx) error {
	const ddl = `
CREATE VIRTUAL TABLE IF NOT EXISTS memory_docs_fts USING fts5(
	shard UNINDEXED,
	seq UNINDEXED,
	path,
	body,
	tokenize='unicode61'
);

CREATE TABLE IF NOT EXISTS space_state (
	name         TEXT PRIMARY KEY,
	state        TEXT NOT NULL,
	updated_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS paused_notes (
	shard       TEXT NOT NULL,
	seq         INTEGER NOT NULL,
	paused_unix INTEGER NOT NULL,
	PRIMARY KEY (shard, seq)
);

CREATE TABLE IF NOT EXISTS access_log (
	id      INTEGER PRIMARY KEY AUTOINCREMENT,
	ts      INTEGER NOT NULL,
	client  TEXT NOT NULL,
	op      TEXT NOT NULL,
	shard   TEXT NOT NULL,
	seq     INTEGER NOT NULL DEFAULT 0,
	tool    TEXT NOT NULL DEFAULT '',
	receipt TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_access_log_note ON access_log(shard, seq, ts);
CREATE INDEX IF NOT EXISTS idx_access_log_ts ON access_log(ts DESC);

CREATE TABLE IF NOT EXISTS session_capsules (
	session_id        TEXT PRIMARY KEY,
	client            TEXT NOT NULL,
	space             TEXT NOT NULL,
	cwd               TEXT NOT NULL DEFAULT '',
	branch            TEXT NOT NULL DEFAULT '',
	prompt_goal       TEXT NOT NULL DEFAULT '',
	files_touched     TEXT NOT NULL DEFAULT '[]',
	commands_run      TEXT NOT NULL DEFAULT '[]',
	research_steps    TEXT NOT NULL DEFAULT '[]',
	files_modified    TEXT NOT NULL DEFAULT '[]',
	verification_runs TEXT NOT NULL DEFAULT '[]',
	outcome_summary   TEXT NOT NULL DEFAULT '',
	tool_count        INTEGER NOT NULL DEFAULT 0,
	promoted_seq      INTEGER NOT NULL DEFAULT 0,
	trace_root         TEXT NOT NULL DEFAULT '',
	receipt_token      TEXT NOT NULL DEFAULT '',
	saved_steps_est    INTEGER NOT NULL DEFAULT 0,
	memory_layer       INTEGER NOT NULL DEFAULT 2,
	quality_tier       TEXT NOT NULL DEFAULT 'working',
	discarded_attempts TEXT NOT NULL DEFAULT '[]',
	reuse_count        INTEGER NOT NULL DEFAULT 0,
	created_unix       INTEGER NOT NULL,
	updated_unix       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_capsules_space_ts ON session_capsules(space, updated_unix DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS session_capsules_fts USING fts5(
	session_id UNINDEXED,
	space UNINDEXED,
	prompt_goal,
	files_touched,
	commands_run,
	outcome_summary,
	tokenize='unicode61'
);

CREATE TABLE IF NOT EXISTS memory_edges (
	shard      TEXT NOT NULL,
	src_seq    INTEGER NOT NULL,
	src_path   TEXT NOT NULL DEFAULT '',
	dst_target TEXT NOT NULL,
	raw_target TEXT NOT NULL DEFAULT '',
	edge_kind  TEXT NOT NULL,
	PRIMARY KEY (shard, src_seq, dst_target, edge_kind)
);
CREATE INDEX IF NOT EXISTS idx_memory_edges_dst ON memory_edges(shard, dst_target);

CREATE TABLE IF NOT EXISTS memory_tags (
	shard TEXT NOT NULL,
	seq   INTEGER NOT NULL,
	tag   TEXT NOT NULL,
	PRIMARY KEY (shard, seq, tag)
);
CREATE INDEX IF NOT EXISTS idx_memory_tags_tag ON memory_tags(shard, tag);

CREATE TABLE IF NOT EXISTS memory_node_meta (
	shard      TEXT NOT NULL,
	seq        INTEGER NOT NULL,
	path       TEXT NOT NULL DEFAULT '',
	norm_stem  TEXT NOT NULL DEFAULT '',
	norm_path  TEXT NOT NULL DEFAULT '',
	aliases    TEXT NOT NULL DEFAULT '[]',
	PRIMARY KEY (shard, seq)
);
CREATE INDEX IF NOT EXISTS idx_memory_node_meta_stem ON memory_node_meta(shard, norm_stem);

CREATE VIRTUAL TABLE IF NOT EXISTS memory_docs_fts_v2 USING fts5(
	shard UNINDEXED,
	seq UNINDEXED,
	path,
	body,
	tokenize='porter unicode61 remove_diacritics 2'
);

CREATE VIRTUAL TABLE IF NOT EXISTS session_capsules_fts_v2 USING fts5(
	session_id UNINDEXED,
	space UNINDEXED,
	prompt_goal,
	files_touched,
	commands_run,
	outcome_summary,
	tokenize='porter unicode61 remove_diacritics 2'
);

CREATE TABLE IF NOT EXISTS memory_code_anchors (
	shard       TEXT NOT NULL,
	seq         INTEGER NOT NULL,
	anchor_kind TEXT NOT NULL,
	anchor_key  TEXT NOT NULL,
	weight      REAL NOT NULL DEFAULT 1.0,
	PRIMARY KEY (shard, seq, anchor_kind, anchor_key)
);
CREATE INDEX IF NOT EXISTS idx_memory_code_anchors_lookup ON memory_code_anchors(anchor_key, shard);

CREATE TABLE IF NOT EXISTS memory_shingles (
	shard TEXT NOT NULL,
	seq   INTEGER NOT NULL,
	path  TEXT NOT NULL DEFAULT '',
	vec   BLOB NOT NULL,
	PRIMARY KEY (shard, seq)
);

CREATE TABLE IF NOT EXISTS memindex_meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_epistemic_meta (
	shard                  TEXT NOT NULL,
	seq                    INTEGER NOT NULL,
	basis                  TEXT NOT NULL,
	writer_client          TEXT NOT NULL DEFAULT '',
	corroborated_at        INTEGER NOT NULL DEFAULT 0,
	authority_conflict_seq INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (shard, seq)
);
`
	if _, err := tx.ExecContext(context.Background(), ddl); err != nil {
		return fmt.Errorf("memindex: migrate fts/access tables: %w", err)
	}
	if err := fragstore.Migration(tx); err != nil {
		return err
	}
	for _, alter := range []string{
		`ALTER TABLE session_capsules ADD COLUMN research_steps TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE session_capsules ADD COLUMN files_modified TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE session_capsules ADD COLUMN verification_runs TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE session_capsules ADD COLUMN trace_root TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE session_capsules ADD COLUMN receipt_token TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE session_capsules ADD COLUMN saved_steps_est INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE session_capsules ADD COLUMN memory_layer INTEGER NOT NULL DEFAULT 2`,
		`ALTER TABLE session_capsules ADD COLUMN quality_tier TEXT NOT NULL DEFAULT 'working'`,
		`ALTER TABLE session_capsules ADD COLUMN discarded_attempts TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE session_capsules ADD COLUMN reuse_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE session_capsules ADD COLUMN step_seq INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE session_capsules ADD COLUMN last_edit_step INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE session_capsules ADD COLUMN last_verify_pass_step INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE session_capsules ADD COLUMN noop_verify_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE session_capsules ADD COLUMN trajectory_json TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE memory_code_anchors ADD COLUMN file_sha256 TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE memory_code_anchors ADD COLUMN recorded_unix INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE memory_epistemic_meta ADD COLUMN authority_conflict_seq INTEGER NOT NULL DEFAULT 0`,
	} {
		if _, err := tx.ExecContext(context.Background(), alter); err != nil {
			if !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return fmt.Errorf("memindex: migrate session_capsules column: %w", err)
			}
		}
	}
	return migrateVaultAuditTx(tx)
}

// Index provides fast local SQLite FTS5 keyword search, per-Space pause/archive state,
// and local client access audit logging on top of nektar-core/store.DB.
type Index struct {
	db      *store.DB
	NowFunc func() time.Time
}

// New attaches an Index to an already-migrated *store.DB (ensuring migrations and v2 hybrid backfill are applied).
func New(db *store.DB) (*Index, error) {
	if db == nil {
		return nil, fmt.Errorf("memindex: db is required")
	}
	if err := db.ApplyMigrations(Migration); err != nil {
		return nil, err
	}
	idx := &Index{db: db}
	_ = idx.ensureHybridBackfill(context.Background())
	return idx, nil
}

type backfillFTSDoc struct {
	shard string
	seq   int64
	path  string
	body  string
}

type backfillSessRow struct {
	sid, space, goal, files, cmds, outcome string
}

func loadBackfillFTSDocsTx(ctx context.Context, tx *sql.Tx) ([]backfillFTSDoc, error) {
	rows, err := tx.QueryContext(ctx, `SELECT shard, seq, path, body FROM memory_docs_fts`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var docs []backfillFTSDoc
	for rows.Next() {
		var d backfillFTSDoc
		if rows.Scan(&d.shard, &d.seq, &d.path, &d.body) == nil && d.seq > 0 && d.shard != "" {
			docs = append(docs, d)
		}
	}
	return docs, rows.Err()
}

func loadBackfillSessionsTx(ctx context.Context, tx *sql.Tx) ([]backfillSessRow, error) {
	sRows, err := tx.QueryContext(ctx, `SELECT session_id, space, prompt_goal, files_touched, commands_run, outcome_summary FROM session_capsules_fts`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sRows.Close() }()
	var caps []backfillSessRow
	for sRows.Next() {
		var sr backfillSessRow
		if sRows.Scan(&sr.sid, &sr.space, &sr.goal, &sr.files, &sr.cmds, &sr.outcome) == nil && sr.sid != "" {
			caps = append(caps, sr)
		}
	}
	return caps, sRows.Err()
}

func (idx *Index) ensureHybridBackfill(ctx context.Context) error {
	if idx == nil || idx.db == nil {
		return nil
	}
	rdb, unlock := idx.db.ReadConn()
	var done string
	_ = rdb.QueryRowContext(ctx, `SELECT value FROM memindex_meta WHERE key = 'hybrid_v2_backfilled'`).Scan(&done)
	unlock()
	if done == "1" {
		return nil
	}

	return idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		var already string
		if tx.QueryRowContext(ctx, `SELECT value FROM memindex_meta WHERE key = 'hybrid_v2_backfilled'`).Scan(&already) == nil && already == "1" {
			return nil
		}
		if docs, err := loadBackfillFTSDocsTx(ctx, tx); err == nil {
			for _, d := range docs {
				safe := strings.TrimSpace(stripInlineLockedCallouts(d.body))
				if safe == "" {
					continue
				}
				_, _ = tx.ExecContext(ctx, `DELETE FROM memory_docs_fts_v2 WHERE shard = ? AND seq = ?`, d.shard, d.seq)
				_, _ = tx.ExecContext(ctx, `INSERT INTO memory_docs_fts_v2(shard, seq, path, body) VALUES (?, ?, ?, ?)`, d.shard, d.seq, d.path, expandFTSv2BodyWithIdentifierSplits(safe))
				_ = indexCodeAnchorsTx(ctx, tx, d.shard, d.seq, d.path, safe)
				_ = indexShinglesTx(ctx, tx, d.shard, d.seq, d.path, safe)
			}
		}
		if caps, sErr := loadBackfillSessionsTx(ctx, tx); sErr == nil {
			for _, sr := range caps {
				_, _ = tx.ExecContext(ctx, `DELETE FROM session_capsules_fts_v2 WHERE session_id = ?`, sr.sid)
				_, _ = tx.ExecContext(ctx,
					`INSERT INTO session_capsules_fts_v2(session_id, space, prompt_goal, files_touched, commands_run, outcome_summary) VALUES (?, ?, ?, ?, ?, ?)`,
					sr.sid, sr.space, sr.goal, sr.files, sr.cmds, sr.outcome)
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO memindex_meta(key, value) VALUES ('hybrid_v2_backfilled', '1')`)
		return err
	})
}

// IndexFragment indexes an unencrypted or Private (Level < LockedNoteLevel) note into FTS5,
// Porter FTS5 v2, code anchors, and shingle vectors.
// Locked notes (Level >= 80) and inline `[!LOCK]` callouts are NEVER written into unencrypted tables.
func (idx *Index) IndexFragment(ctx context.Context, shard string, seq int64, level int, relPath, body string) error {
	if idx == nil || idx.db == nil || seq <= 0 || strings.TrimSpace(shard) == "" {
		return nil
	}
	if memengine.IsSystemShard(shard) || level >= memengine.LockedNoteLevel {
		return idx.DeleteFragment(ctx, shard, seq)
	}
	safe := strings.TrimSpace(stripInlineLockedCallouts(body))
	if safe == "" {
		return idx.DeleteFragment(ctx, shard, seq)
	}
	return idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM memory_docs_fts WHERE shard = ? AND seq = ?`, shard, seq); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO memory_docs_fts(shard, seq, path, body) VALUES (?, ?, ?, ?)`, shard, seq, relPath, safe); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM memory_docs_fts_v2 WHERE shard = ? AND seq = ?`, shard, seq); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO memory_docs_fts_v2(shard, seq, path, body) VALUES (?, ?, ?, ?)`, shard, seq, relPath, expandFTSv2BodyWithIdentifierSplits(safe)); err != nil {
			return err
		}
		if err := indexCodeAnchorsTx(ctx, tx, shard, seq, relPath, safe); err != nil {
			return err
		}
		if err := indexShinglesTx(ctx, tx, shard, seq, relPath, safe); err != nil {
			return err
		}
		return indexFragmentGraphTx(ctx, tx, shard, seq, relPath, safe)
	})
}

// DeleteFragment removes a forgotten or locked note from all FTS5, code-anchor, shingle, and graph indexes.
func (idx *Index) DeleteFragment(ctx context.Context, shard string, seq int64) error {
	if idx == nil || idx.db == nil {
		return nil
	}
	return idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM memory_docs_fts WHERE shard = ? AND seq = ?`, shard, seq); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM memory_docs_fts_v2 WHERE shard = ? AND seq = ?`, shard, seq); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM memory_code_anchors WHERE shard = ? AND seq = ?`, shard, seq); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM memory_shingles WHERE shard = ? AND seq = ?`, shard, seq); err != nil {
			return err
		}
		return deleteFragmentGraphTx(ctx, tx, shard, seq)
	})
}

// buildFTSQuery sanitizes free-form user text into a safe FTS5 prefix/OR query so punctuation never throws syntax errors.
func buildFTSQuery(raw string) string {
	var tokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tok := strings.ToLower(cur.String())
			if len(tok) >= 2 {
				tokens = append(tokens, `"`+tok+`"*`)
			}
			cur.Reset()
		}
	}
	for _, r := range raw {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	if len(tokens) == 0 {
		return ""
	}
	if len(tokens) > 12 {
		tokens = tokens[:12]
	}
	return strings.Join(tokens, " OR ")
}

// SearchFTS runs a BM25-ranked full-text keyword search across one Space (or all Spaces when shard == "").
func (idx *Index) SearchFTS(ctx context.Context, query, shard string, limit int) ([]SearchHit, error) {
	if idx == nil || idx.db == nil {
		return nil, nil
	}
	ftsQ := buildFTSQuery(query)
	if ftsQ == "" {
		return nil, nil
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()

	var (
		rows *sql.Rows
		err  error
	)
	if strings.TrimSpace(shard) != "" {
		rows, err = rdb.QueryContext(ctx,
			`SELECT shard, seq, path, bm25(memory_docs_fts) AS r FROM memory_docs_fts WHERE memory_docs_fts MATCH ? AND shard = ? ORDER BY r ASC LIMIT ?`,
			ftsQ, strings.TrimSpace(shard), limit)
	} else {
		rows, err = rdb.QueryContext(ctx,
			`SELECT shard, seq, path, bm25(memory_docs_fts) AS r FROM memory_docs_fts WHERE memory_docs_fts MATCH ? ORDER BY r ASC LIMIT ?`,
			ftsQ, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SearchHit
	for rows.Next() {
		var h SearchHit
		if scanErr := rows.Scan(&h.Shard, &h.Seq, &h.Path, &h.Rank); scanErr == nil {
			out = append(out, h)
		}
	}
	return out, rows.Err()
}

// SetSpaceState transitions a Space between active, paused, and archived.
func (idx *Index) SetSpaceState(ctx context.Context, space, state string) error {
	name := strings.TrimSpace(space)
	st := strings.ToLower(strings.TrimSpace(state))
	if name == "" {
		return fmt.Errorf("memindex: space name is required")
	}
	switch st {
	case "", SpaceActive:
		return idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM space_state WHERE name = ?`, name)
			return err
		})
	case SpacePaused, SpaceArchived:
		return idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx,
				`INSERT INTO space_state(name, state, updated_unix) VALUES (?, ?, ?)
				 ON CONFLICT(name) DO UPDATE SET state = excluded.state, updated_unix = excluded.updated_unix`,
				name, st, time.Now().Unix())
			return err
		})
	default:
		return fmt.Errorf("memindex: invalid space state %q (want active|paused|archived)", state)
	}
}

// GetSpaceState returns the current state of space ("active" when unset).
func (idx *Index) GetSpaceState(ctx context.Context, space string) string {
	if idx == nil || idx.db == nil || strings.TrimSpace(space) == "" {
		return SpaceActive
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()
	var st string
	if err := rdb.QueryRowContext(ctx, `SELECT state FROM space_state WHERE name = ?`, strings.TrimSpace(space)).Scan(&st); err != nil {
		return SpaceActive
	}
	return st
}

// ListSpaceStates returns all non-active Space states.
func (idx *Index) ListSpaceStates(ctx context.Context) (map[string]string, error) {
	out := make(map[string]string)
	if idx == nil || idx.db == nil {
		return out, nil
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()
	rows, err := rdb.QueryContext(ctx, `SELECT name, state FROM space_state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name, st string
		if rows.Scan(&name, &st) == nil {
			out[name] = st
		}
	}
	return out, rows.Err()
}

// SetNotePaused pauses or unpauses a specific note from AI client recall.
func (idx *Index) SetNotePaused(ctx context.Context, shard string, seq int64, paused bool) error {
	return idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		if !paused {
			_, err := tx.ExecContext(ctx, `DELETE FROM paused_notes WHERE shard = ? AND seq = ?`, shard, seq)
			return err
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO paused_notes(shard, seq, paused_unix) VALUES (?, ?, ?)
			 ON CONFLICT(shard, seq) DO UPDATE SET paused_unix = excluded.paused_unix`,
			shard, seq, time.Now().Unix())
		return err
	})
}

// IsNotePaused reports whether (shard, seq) is currently paused.
func (idx *Index) IsNotePaused(ctx context.Context, shard string, seq int64) bool {
	if idx == nil || idx.db == nil {
		return false
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()
	var n int
	return rdb.QueryRowContext(ctx, `SELECT 1 FROM paused_notes WHERE shard = ? AND seq = ?`, shard, seq).Scan(&n) == nil
}

// RecordAccess appends a local access event and enforces the ring buffer cap.
func (idx *Index) RecordAccess(ctx context.Context, rec AccessLogRecord) error {
	if idx == nil || idx.db == nil {
		return nil
	}
	ts := rec.TimeUnix
	if ts <= 0 {
		ts = time.Now().Unix()
	}
	return idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO access_log(ts, client, op, shard, seq, tool, receipt) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			ts, rec.Client, rec.Op, rec.Shard, rec.Seq, rec.Tool, rec.Receipt); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`DELETE FROM access_log WHERE id NOT IN (SELECT id FROM access_log ORDER BY id DESC LIMIT ?)`,
			AccessLogCap)
		return err
	})
}

// ListAccessLog returns the most recent local client access records (newest first).
func (idx *Index) ListAccessLog(ctx context.Context, limit int) ([]AccessLogRecord, error) {
	if idx == nil || idx.db == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()
	rows, err := rdb.QueryContext(ctx,
		`SELECT id, ts, client, op, shard, seq, tool, receipt FROM access_log ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccessLogRecord
	for rows.Next() {
		var r AccessLogRecord
		if rows.Scan(&r.ID, &r.TimeUnix, &r.Client, &r.Op, &r.Shard, &r.Seq, &r.Tool, &r.Receipt) == nil {
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

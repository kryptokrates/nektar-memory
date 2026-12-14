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

// SearchHit represents one FTS5 keyword match in a Space.
type SearchHit struct {
	Shard string  `json:"shard"`
	Seq   int64   `json:"seq"`
	Path  string  `json:"path,omitempty"`
	Rank  float64 `json:"rank"`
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
`
	if _, err := tx.ExecContext(context.Background(), ddl); err != nil {
		return fmt.Errorf("memindex: migrate fts/access tables: %w", err)
	}
	return nil
}

// Index provides fast local SQLite FTS5 keyword search, per-Space pause/archive state,
// and local client access audit logging on top of nektar-core/store.DB.
type Index struct {
	db *store.DB
}

// New attaches an Index to an already-migrated *store.DB (ensuring migrations are applied).
func New(db *store.DB) (*Index, error) {
	if db == nil {
		return nil, fmt.Errorf("memindex: db is required")
	}
	if err := db.ApplyMigrations(Migration); err != nil {
		return nil, err
	}
	return &Index{db: db}, nil
}

// IndexFragment indexes an unencrypted or Private (Level < LockedNoteLevel) note into FTS5.
// Locked notes (Level >= 80) are NEVER written into unencrypted FTS5 tables.
func (idx *Index) IndexFragment(ctx context.Context, shard string, seq int64, level int, relPath, body string) error {
	if idx == nil || idx.db == nil || seq <= 0 || strings.TrimSpace(shard) == "" {
		return nil
	}
	if memengine.IsSystemShard(shard) || level >= memengine.LockedNoteLevel {
		return idx.DeleteFragment(ctx, shard, seq)
	}
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return nil
	}
	return idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM memory_docs_fts WHERE shard = ? AND seq = ?`, shard, seq); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO memory_docs_fts(shard, seq, path, body) VALUES (?, ?, ?, ?)`, shard, seq, relPath, trimmed)
		return err
	})
}

// DeleteFragment removes a forgotten or locked note from the FTS5 index.
func (idx *Index) DeleteFragment(ctx context.Context, shard string, seq int64) error {
	if idx == nil || idx.db == nil {
		return nil
	}
	return idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM memory_docs_fts WHERE shard = ? AND seq = ?`, shard, seq)
		return err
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

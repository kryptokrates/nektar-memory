package memindex

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
)

// VaultAuditEntry records one permanent, secret-free audit event behind the Glass Wall
// (Secret Door seals, unlocks, device revocations, Vault Access Level reads, updates, and disk unseals).
// Secret values and raw command arguments MUST NEVER be passed into any field of VaultAuditEntry.
type VaultAuditEntry struct {
	ID          int64  `json:"id"`
	TimeUnix    int64  `json:"ts"`
	Event       string `json:"event"`
	Actor       string `json:"actor"`
	Space       string `json:"space"`
	Target      string `json:"target"`
	Outcome     string `json:"outcome"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

func migrateVaultAuditTx(tx *sql.Tx) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS vault_audit_log (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	ts          INTEGER NOT NULL,
	event       TEXT NOT NULL,
	actor       TEXT NOT NULL,
	space       TEXT NOT NULL,
	target      TEXT NOT NULL,
	outcome     TEXT NOT NULL DEFAULT 'ok',
	fingerprint TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_vault_audit_log_ts ON vault_audit_log(ts DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_vault_audit_log_space ON vault_audit_log(space, ts DESC);

CREATE TABLE IF NOT EXISTS vault_disk_unlock_counts (
	space   TEXT NOT NULL,
	seq     INTEGER NOT NULL,
	count   INTEGER NOT NULL DEFAULT 0,
	last_ts INTEGER NOT NULL,
	PRIMARY KEY (space, seq)
);
`
	_, err := tx.ExecContext(context.Background(), ddl)
	return err
}

func sanitizeAuditField(s string, maxLen int) string {
	clean := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	if idx := strings.IndexByte(clean, '='); idx > 0 && strings.Contains(strings.ToLower(clean), "secret") {
		clean = clean[:idx]
	}
	r := []rune(clean)
	if len(r) > maxLen {
		return string(r[:maxLen])
	}
	return clean
}

// RecordVaultAuditDB appends a permanent secret-free Glass Wall event directly to db (never ring-evicted).
func RecordVaultAuditDB(ctx context.Context, db *store.DB, e VaultAuditEntry) error {
	if db == nil {
		return nil
	}
	ts := e.TimeUnix
	if ts <= 0 {
		ts = time.Now().Unix()
	}
	ev := sanitizeAuditField(e.Event, 64)
	if ev == "" {
		return nil
	}
	actor := sanitizeAuditField(e.Actor, 64)
	if actor == "" {
		actor = "owner"
	}
	space := sanitizeAuditField(e.Space, 96)
	if space == "" {
		space = "brain"
	}
	target := sanitizeAuditField(e.Target, 160)
	outcome := sanitizeAuditField(e.Outcome, 48)
	if outcome == "" {
		outcome = "ok"
	}
	fp := sanitizeAuditField(e.Fingerprint, 72)

	return db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO vault_audit_log(ts, event, actor, space, target, outcome, fingerprint) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			ts, ev, actor, space, target, outcome, fp,
		)
		return err
	})
}

// RecordVaultAudit appends a permanent secret-free Glass Wall audit record via Index.
func (idx *Index) RecordVaultAudit(ctx context.Context, e VaultAuditEntry) error {
	if idx == nil || idx.db == nil {
		return nil
	}
	if e.TimeUnix <= 0 {
		e.TimeUnix = idx.now().Unix()
	}
	return RecordVaultAuditDB(ctx, idx.db, e)
}

// ListVaultAudit returns the most recent permanent Glass Wall audit records (newest first).
func (idx *Index) ListVaultAudit(ctx context.Context, space string, limit int) ([]VaultAuditEntry, error) {
	if idx == nil || idx.db == nil {
		return nil, nil
	}
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()

	sp := strings.TrimSpace(space)
	var (
		rows *sql.Rows
		err  error
	)
	if sp != "" {
		rows, err = rdb.QueryContext(ctx,
			`SELECT id, ts, event, actor, space, target, outcome, fingerprint FROM vault_audit_log WHERE space = ? ORDER BY ts DESC, id DESC LIMIT ?`,
			sp, limit,
		)
	} else {
		rows, err = rdb.QueryContext(ctx,
			`SELECT id, ts, event, actor, space, target, outcome, fingerprint FROM vault_audit_log ORDER BY ts DESC, id DESC LIMIT ?`,
			limit,
		)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []VaultAuditEntry
	for rows.Next() {
		var e VaultAuditEntry
		if rows.Scan(&e.ID, &e.TimeUnix, &e.Event, &e.Actor, &e.Space, &e.Target, &e.Outcome, &e.Fingerprint) == nil {
			out = append(out, e)
		}
	}
	return out, rows.Err()
}

// CountVaultAuditEvents returns the total number of permanent Glass Wall audit entries.
func (idx *Index) CountVaultAuditEvents(ctx context.Context) int {
	if idx == nil || idx.db == nil {
		return 0
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()
	var n int
	_ = rdb.QueryRowContext(ctx, `SELECT COUNT(1) FROM vault_audit_log`).Scan(&n)
	return n
}

// IncrementDiskUnlockCount atomically increments and returns how many times (space, seq) was unlocked to plaintext disk.
func (idx *Index) IncrementDiskUnlockCount(ctx context.Context, space string, seq int64) (int, error) {
	if idx == nil || idx.db == nil || seq <= 0 {
		return 0, nil
	}
	sp := strings.TrimSpace(space)
	now := idx.now().Unix()
	var count int
	err := idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, e := tx.ExecContext(ctx,
			`INSERT INTO vault_disk_unlock_counts(space, seq, count, last_ts) VALUES (?, ?, 1, ?)
			 ON CONFLICT(space, seq) DO UPDATE SET count = count + 1, last_ts = excluded.last_ts`,
			sp, seq, now,
		); e != nil {
			return e
		}
		return tx.QueryRowContext(ctx, `SELECT count FROM vault_disk_unlock_counts WHERE space = ? AND seq = ?`, sp, seq).Scan(&count)
	})
	return count, err
}

// expandFTSv2BodyWithIdentifierSplits appends split sub-tokens for camelCase/PascalCase/digit identifiers
// onto the already lock-stripped shadow text so SQLite Porter FTS5 matches natural-language queries
// ("session cookie") against code symbols ("VerifySessionCookie") without modifying stored Markdown.
func expandFTSv2BodyWithIdentifierSplits(safe string) string {
	toks := memengine.SplitIdentifierTokens(safe)
	if len(toks) == 0 {
		return safe
	}
	lowerSafe := strings.ToLower(safe)
	var extra []string
	seen := make(map[string]bool, 32)
	for _, tok := range toks {
		if seen[tok] {
			continue
		}
		seen[tok] = true
		if !strings.Contains(lowerSafe, " "+tok+" ") {
			extra = append(extra, tok)
		}
	}
	if len(extra) == 0 {
		return safe
	}
	return safe + "\n" + strings.Join(extra, " ")
}

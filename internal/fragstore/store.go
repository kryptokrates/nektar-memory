package fragstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/store"
)

// Migration creates SQLite tables for Pinned Rule pins, Fragment-to-Gate Rule bindings,
// secret-free Clearance KeyRing metadata, Memory Defense event ring buffer, and domain-scoped Door skip hashes.
func Migration(tx *sql.Tx) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS authority_fragments (
	shard       TEXT NOT NULL,
	seq         INTEGER NOT NULL,
	hdp         TEXT NOT NULL,
	signer_pub  TEXT NOT NULL DEFAULT '',
	pinned_unix INTEGER NOT NULL,
	PRIMARY KEY (shard, seq)
);

-- Append-only ledger of Pinned Rule transitions (arXiv:2506.13246v1 §2 historical grounding).
-- authority_fragments above is a rebuildable projection of the latest event per (shard, seq).
CREATE TABLE IF NOT EXISTS authority_fragment_events (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	shard      TEXT NOT NULL,
	seq        INTEGER NOT NULL,
	hdp        TEXT NOT NULL DEFAULT '',
	signer_pub TEXT NOT NULL DEFAULT '',
	pinned     INTEGER NOT NULL,
	event_unix INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_frag_events_lookup ON authority_fragment_events(shard, seq, id DESC);

CREATE TABLE IF NOT EXISTS active_law_fragments (
	shard          TEXT NOT NULL,
	seq            INTEGER NOT NULL,
	hdp            TEXT NOT NULL,
	rule_hash      TEXT NOT NULL,
	rule_text      TEXT NOT NULL,
	template_kind  TEXT NOT NULL DEFAULT '',
	target_pattern TEXT NOT NULL DEFAULT '',
	armed_unix     INTEGER NOT NULL,
	PRIMARY KEY (shard, seq, rule_hash)
);

CREATE TABLE IF NOT EXISTS issued_keyrings (
	clearance_root     TEXT PRIMARY KEY,
	space              TEXT NOT NULL,
	label              TEXT NOT NULL DEFAULT '',
	allowed_zones_json TEXT NOT NULL DEFAULT '[]',
	domains_json       TEXT NOT NULL DEFAULT '[]',
	min_epoch          INTEGER NOT NULL DEFAULT 1,
	max_epoch          INTEGER NOT NULL DEFAULT 1,
	recipient_pub      TEXT NOT NULL DEFAULT '',
	issued_unix        INTEGER NOT NULL,
	expires_unix       INTEGER NOT NULL DEFAULT 0,
	revoked_unix       INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS security_events (
	id      INTEGER PRIMARY KEY AUTOINCREMENT,
	ts      INTEGER NOT NULL,
	space   TEXT NOT NULL,
	channel TEXT NOT NULL,
	kind    TEXT NOT NULL,
	detail  TEXT NOT NULL,
	blocked INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_security_events_ts ON security_events(ts DESC);

CREATE TABLE IF NOT EXISTS door_skip_rules (
	space        TEXT NOT NULL,
	domain       TEXT NOT NULL DEFAULT 'default',
	match_kind   TEXT NOT NULL,
	match_value  TEXT NOT NULL,
	label        TEXT NOT NULL DEFAULT '',
	created_unix INTEGER NOT NULL,
	PRIMARY KEY (space, domain, match_kind, match_value)
);
`
	if _, err := tx.ExecContext(context.Background(), ddl); err != nil {
		return fmt.Errorf("fragstore: migrate tables: %w", err)
	}
	return nil
}

// ParseFlexibleTimeBound parses Unix seconds, "now", relative windows ("7d", "24h", "30m"), or ISO-8601 dates.
func ParseFlexibleTimeBound(raw string, now time.Time) (int64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, true
	}
	low := strings.ToLower(s)
	if low == "now" {
		return now.Unix(), true
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n >= 0 {
		return n, true
	}
	if len(low) >= 2 {
		unit := low[len(low)-1]
		if v, err := strconv.ParseInt(low[:len(low)-1], 10, 64); err == nil && v > 0 {
			switch unit {
			case 'd':
				return now.Add(-time.Duration(v) * 24 * time.Hour).Unix(), true
			case 'h':
				return now.Add(-time.Duration(v) * time.Hour).Unix(), true
			case 'm':
				return now.Add(-time.Duration(v) * time.Minute).Unix(), true
			}
		}
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.Unix(), true
		}
	}
	return 0, false
}

// AuthorityFragmentRow pins one Owner-signed Memory Fragment as a Pinned Rule (§9).
type AuthorityFragmentRow struct {
	Shard      string `json:"space"`
	Seq        int64  `json:"seq"`
	HDP        string `json:"hdp"`
	SignerPub  string `json:"signerPub,omitempty"`
	PinnedUnix int64  `json:"pinnedUnix"`
}

// AuthorityFragmentEvent is one immutable pin/unpin event in the append-only authority log.
type AuthorityFragmentEvent struct {
	ID        int64  `json:"id"`
	Shard     string `json:"space"`
	Seq       int64  `json:"seq"`
	HDP       string `json:"hdp,omitempty"`
	SignerPub string `json:"signerPub,omitempty"`
	Pinned    bool   `json:"pinned"`
	EventUnix int64  `json:"eventUnix"`
}

// SetAuthorityFragment appends an immutable pin/unpin event to authority_fragment_events and
// updates the rebuildable authority_fragments projection atomically in the same transaction.
func SetAuthorityFragment(ctx context.Context, db *store.DB, row AuthorityFragmentRow, pinned bool) error {
	if db == nil || strings.TrimSpace(row.Shard) == "" || row.Seq <= 0 {
		return nil
	}
	ts := row.PinnedUnix
	if ts <= 0 {
		ts = time.Now().Unix()
	}
	sh := strings.TrimSpace(row.Shard)
	hdp := strings.ToLower(strings.TrimSpace(row.HDP))
	signer := strings.TrimSpace(row.SignerPub)
	pinInt := 0
	if pinned {
		pinInt = 1
	}
	return db.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO authority_fragment_events(shard, seq, hdp, signer_pub, pinned, event_unix) VALUES (?, ?, ?, ?, ?, ?)`,
			sh, row.Seq, hdp, signer, pinInt, ts); err != nil {
			return err
		}
		if !pinned {
			_, err := tx.ExecContext(ctx, `DELETE FROM authority_fragments WHERE shard = ? AND seq = ?`, sh, row.Seq)
			return err
		}
		_, err := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO authority_fragments(shard, seq, hdp, signer_pub, pinned_unix) VALUES (?, ?, ?, ?, ?)`,
			sh, row.Seq, hdp, signer, ts)
		return err
	})
}

// UnpinAuthorityFragmentTx appends a pinned=0 tombstone event (preserving history) and removes the
// note from the active authority_fragments projection inside an existing WriteTx.
func UnpinAuthorityFragmentTx(ctx context.Context, tx *sql.Tx, shard string, seq, ts int64) error {
	if tx == nil || strings.TrimSpace(shard) == "" || seq <= 0 {
		return nil
	}
	sh := strings.TrimSpace(shard)
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM authority_fragments WHERE shard = ? AND seq = ?`, sh, seq).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	if ts <= 0 {
		ts = time.Now().Unix()
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO authority_fragment_events(shard, seq, hdp, signer_pub, pinned, event_unix) VALUES (?, ?, '', '', 0, ?)`,
		sh, seq, ts); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM authority_fragments WHERE shard = ? AND seq = ?`, sh, seq)
	return err
}

// IsAuthorityFragmentAt reports whether (shard, seq) was pinned at asOfUnix using the append-only event log.
func IsAuthorityFragmentAt(ctx context.Context, db *store.DB, shard string, seq, asOfUnix int64) bool {
	if db == nil || seq <= 0 {
		return false
	}
	rdb, unlock := db.ReadConn()
	defer unlock()
	var pinned int
	if err := rdb.QueryRowContext(ctx,
		`SELECT pinned FROM authority_fragment_events WHERE shard = ? AND seq = ? AND event_unix <= ? ORDER BY id DESC LIMIT 1`,
		strings.TrimSpace(shard), seq, asOfUnix).Scan(&pinned); err != nil {
		return false
	}
	return pinned == 1
}

// ListAuthorityFragmentEvents returns the full immutable pin/unpin event history for shard.
func ListAuthorityFragmentEvents(ctx context.Context, db *store.DB, shard string) []AuthorityFragmentEvent {
	if db == nil {
		return nil
	}
	rdb, unlock := db.ReadConn()
	defer unlock()
	rows, err := rdb.QueryContext(ctx,
		`SELECT id, shard, seq, hdp, signer_pub, pinned, event_unix FROM authority_fragment_events WHERE shard = ? ORDER BY id ASC`,
		strings.TrimSpace(shard))
	if err != nil {
		return nil
	}
	defer func() { _ = rows.Close() }()
	var out []AuthorityFragmentEvent
	for rows.Next() {
		var ev AuthorityFragmentEvent
		var pinInt int
		if rows.Scan(&ev.ID, &ev.Shard, &ev.Seq, &ev.HDP, &ev.SignerPub, &pinInt, &ev.EventUnix) == nil {
			ev.Pinned = pinInt == 1
			out = append(out, ev)
		}
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

func IsAuthorityFragment(ctx context.Context, db *store.DB, shard string, seq int64) bool {
	if db == nil || seq <= 0 {
		return false
	}
	rdb, unlock := db.ReadConn()
	defer unlock()
	var n int
	return rdb.QueryRowContext(ctx, `SELECT 1 FROM authority_fragments WHERE shard = ? AND seq = ?`, strings.TrimSpace(shard), seq).Scan(&n) == nil
}

func ListAuthorityFragments(ctx context.Context, db *store.DB, shard string) []AuthorityFragmentRow {
	if db == nil {
		return nil
	}
	rdb, unlock := db.ReadConn()
	defer unlock()
	rows, err := rdb.QueryContext(ctx, `SELECT shard, seq, hdp, signer_pub, pinned_unix FROM authority_fragments WHERE shard = ? ORDER BY seq ASC`, strings.TrimSpace(shard))
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []AuthorityFragmentRow
	for rows.Next() {
		var r AuthorityFragmentRow
		if rows.Scan(&r.Shard, &r.Seq, &r.HDP, &r.SignerPub, &r.PinnedUnix) == nil {
			out = append(out, r)
		}
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

func RecordAuthorityConflict(ctx context.Context, db *store.DB, shard string, seq, authSeq int64) {
	if db == nil || seq <= 0 || authSeq <= 0 {
		return
	}
	_ = db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE memory_epistemic_meta SET authority_conflict_seq = ? WHERE shard = ? AND seq = ?`, authSeq, shard, seq)
		return err
	})
}

func GetAuthorityConflictSeq(ctx context.Context, db *store.DB, shard string, seq int64) int64 {
	if db == nil || seq <= 0 {
		return 0
	}
	rdb, unlock := db.ReadConn()
	defer unlock()
	var aSeq int64
	_ = rdb.QueryRowContext(ctx, `SELECT COALESCE(authority_conflict_seq, 0) FROM memory_epistemic_meta WHERE shard = ? AND seq = ?`, shard, seq).Scan(&aSeq)
	return aSeq
}

// ActiveLawRow tracks a Memory Fragment compiled into an enforced `:18420` LawBook / `nektar gate` rule.
type ActiveLawRow struct {
	Shard         string `json:"space"`
	Seq           int64  `json:"seq"`
	HDP           string `json:"hdp"`
	RuleHash      string `json:"ruleHash"`
	RuleText      string `json:"ruleText"`
	TemplateKind  string `json:"templateKind,omitempty"`
	TargetPattern string `json:"targetPattern,omitempty"`
	ArmedUnix     int64  `json:"armedUnix"`
}

func SaveActiveLawFragment(ctx context.Context, db *store.DB, row ActiveLawRow) error {
	if db == nil || row.Shard == "" || row.Seq <= 0 || row.RuleHash == "" {
		return nil
	}
	if row.ArmedUnix <= 0 {
		row.ArmedUnix = time.Now().Unix()
	}
	return db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO active_law_fragments(shard, seq, hdp, rule_hash, rule_text, template_kind, target_pattern, armed_unix) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			row.Shard, row.Seq, row.HDP, row.RuleHash, row.RuleText, row.TemplateKind, row.TargetPattern, row.ArmedUnix)
		return err
	})
}

func ListActiveLawFragments(ctx context.Context, db *store.DB, shard string) []ActiveLawRow {
	if db == nil {
		return nil
	}
	rdb, unlock := db.ReadConn()
	defer unlock()
	rows, err := rdb.QueryContext(ctx,
		`SELECT shard, seq, hdp, rule_hash, rule_text, template_kind, target_pattern, armed_unix FROM active_law_fragments WHERE shard = ? ORDER BY armed_unix DESC, seq DESC`,
		strings.TrimSpace(shard))
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []ActiveLawRow
	for rows.Next() {
		var r ActiveLawRow
		if rows.Scan(&r.Shard, &r.Seq, &r.HDP, &r.RuleHash, &r.RuleText, &r.TemplateKind, &r.TargetPattern, &r.ArmedUnix) == nil {
			out = append(out, r)
		}
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

func HasActiveLawGate(ctx context.Context, db *store.DB, shard string, seq int64) bool {
	if db == nil || seq <= 0 {
		return false
	}
	rdb, unlock := db.ReadConn()
	defer unlock()
	var n int
	return rdb.QueryRowContext(ctx, `SELECT 1 FROM active_law_fragments WHERE shard = ? AND seq = ? LIMIT 1`, shard, seq).Scan(&n) == nil
}

// IssuedKeyRingMeta persists secret-free Clearance KeyRing metadata (zero GGM seeds ever stored).
type IssuedKeyRingMeta struct {
	ClearanceRoot string `json:"clearanceRoot"`
	Space         string `json:"space"`
	Label         string `json:"label,omitempty"`
	AllowedZones  string `json:"allowedZonesJson"`
	Domains       string `json:"domainsJson"`
	MinEpoch      uint64 `json:"minEpoch"`
	MaxEpoch      uint64 `json:"maxEpoch"`
	RecipientPub  string `json:"recipientPub,omitempty"`
	IssuedUnix    int64  `json:"issuedUnix"`
	ExpiresUnix   int64  `json:"expiresUnix,omitempty"`
	RevokedUnix   int64  `json:"revokedUnix,omitempty"`
}

func SaveIssuedKeyRing(ctx context.Context, db *store.DB, m IssuedKeyRingMeta) error {
	if db == nil || strings.TrimSpace(m.ClearanceRoot) == "" {
		return nil
	}
	return db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO issued_keyrings(clearance_root, space, label, allowed_zones_json, domains_json, min_epoch, max_epoch, recipient_pub, issued_unix, expires_unix, revoked_unix)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			strings.ToLower(strings.TrimSpace(m.ClearanceRoot)), m.Space, m.Label, m.AllowedZones, m.Domains,
			m.MinEpoch, m.MaxEpoch, m.RecipientPub, m.IssuedUnix, m.ExpiresUnix, m.RevokedUnix)
		return err
	})
}

func ListIssuedKeyRings(ctx context.Context, db *store.DB, space string) []IssuedKeyRingMeta {
	if db == nil {
		return nil
	}
	rdb, unlock := db.ReadConn()
	defer unlock()
	var (
		rows *sql.Rows
		err  error
	)
	if sp := strings.TrimSpace(space); sp != "" {
		rows, err = rdb.QueryContext(ctx, `SELECT clearance_root, space, label, allowed_zones_json, domains_json, min_epoch, max_epoch, recipient_pub, issued_unix, expires_unix, revoked_unix FROM issued_keyrings WHERE space = ? ORDER BY issued_unix DESC`, sp)
	} else {
		rows, err = rdb.QueryContext(ctx, `SELECT clearance_root, space, label, allowed_zones_json, domains_json, min_epoch, max_epoch, recipient_pub, issued_unix, expires_unix, revoked_unix FROM issued_keyrings ORDER BY issued_unix DESC`)
	}
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []IssuedKeyRingMeta
	for rows.Next() {
		var m IssuedKeyRingMeta
		if rows.Scan(&m.ClearanceRoot, &m.Space, &m.Label, &m.AllowedZones, &m.Domains, &m.MinEpoch, &m.MaxEpoch, &m.RecipientPub, &m.IssuedUnix, &m.ExpiresUnix, &m.RevokedUnix) == nil {
			out = append(out, m)
		}
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

func MarkKeyRingRevoked(ctx context.Context, db *store.DB, clearanceRoot string, revokedUnix int64) (IssuedKeyRingMeta, bool) {
	if db == nil || strings.TrimSpace(clearanceRoot) == "" {
		return IssuedKeyRingMeta{}, false
	}
	cr := strings.ToLower(strings.TrimSpace(clearanceRoot))
	if revokedUnix <= 0 {
		revokedUnix = time.Now().Unix()
	}
	if err := db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE issued_keyrings SET revoked_unix = ? WHERE clearance_root = ? AND revoked_unix = 0`, revokedUnix, cr)
		return err
	}); err != nil {
		return IssuedKeyRingMeta{}, false
	}
	for _, m := range ListIssuedKeyRings(ctx, db, "") {
		if strings.EqualFold(m.ClearanceRoot, cr) {
			return m, true
		}
	}
	return IssuedKeyRingMeta{}, false
}

// SecurityEventRow logs one secret-free Memory Defense block or harvest event.
type SecurityEventRow struct {
	ID      int64  `json:"id"`
	TS      int64  `json:"ts"`
	Space   string `json:"space"`
	Channel string `json:"channel"`
	Kind    string `json:"kind"`
	Detail  string `json:"detail"`
	Blocked bool   `json:"blocked"`
}

func RecordSecurityEvent(ctx context.Context, db *store.DB, ev SecurityEventRow) {
	if db == nil {
		return
	}
	if ev.TS <= 0 {
		ev.TS = time.Now().Unix()
	}
	blockedInt := 0
	if ev.Blocked {
		blockedInt = 1
	}
	_ = db.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO security_events(ts, space, channel, kind, detail, blocked) VALUES (?, ?, ?, ?, ?, ?)`,
			ev.TS, ev.Space, ev.Channel, ev.Kind, ev.Detail, blockedInt); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM security_events WHERE id NOT IN (SELECT id FROM security_events ORDER BY id DESC LIMIT 10000)`)
		return err
	})
}

func ListSecurityEvents(ctx context.Context, db *store.DB, space string, sinceUnix int64, limit int) []SecurityEventRow {
	if db == nil {
		return nil
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rdb, unlock := db.ReadConn()
	defer unlock()
	var (
		rows *sql.Rows
		err  error
	)
	if sp := strings.TrimSpace(space); sp != "" {
		rows, err = rdb.QueryContext(ctx, `SELECT id, ts, space, channel, kind, detail, blocked FROM security_events WHERE space = ? AND ts >= ? ORDER BY id DESC LIMIT ?`, sp, sinceUnix, limit)
	} else {
		rows, err = rdb.QueryContext(ctx, `SELECT id, ts, space, channel, kind, detail, blocked FROM security_events WHERE ts >= ? ORDER BY id DESC LIMIT ?`, sinceUnix, limit)
	}
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []SecurityEventRow
	for rows.Next() {
		var r SecurityEventRow
		var b int
		if rows.Scan(&r.ID, &r.TS, &r.Space, &r.Channel, &r.Kind, &r.Detail, &b) == nil {
			r.Blocked = b != 0
			out = append(out, r)
		}
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

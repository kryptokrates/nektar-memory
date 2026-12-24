package memindex

import (
	"context"
	"database/sql"
	"strings"
)

// NoteWriters maps every fragment seq in shard to the client that wrote it (for "who edited what"
// history views). Local access-log writes win; memory_epistemic_meta.writer_client fills any gaps.
func (idx *Index) NoteWriters(ctx context.Context, shard string) map[int64]string {
	out := make(map[int64]string)
	if idx == nil || idx.db == nil || strings.TrimSpace(shard) == "" {
		return out
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()
	_ = scanSeqClients(ctx, rdb, out, true,
		`SELECT seq, client FROM access_log WHERE shard = ? AND op = 'write' AND seq > 0 ORDER BY id ASC`, shard)
	_ = scanSeqClients(ctx, rdb, out, false,
		`SELECT seq, writer_client FROM memory_epistemic_meta WHERE shard = ? AND writer_client <> ''`, shard)
	return out
}

func scanSeqClients(ctx context.Context, rdb *sql.DB, out map[int64]string, overwrite bool, query string, args ...any) error {
	rows, err := rdb.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var seq int64
		var client string
		if rows.Scan(&seq, &client) != nil || strings.TrimSpace(client) == "" {
			continue
		}
		if _, exists := out[seq]; overwrite || !exists {
			out[seq] = strings.TrimSpace(client)
		}
	}
	return rows.Err()
}

// ListPausedSeqs returns the set of paused fragment sequence numbers in shard.
func (idx *Index) ListPausedSeqs(ctx context.Context, shard string) map[int64]bool {
	out := make(map[int64]bool)
	if idx == nil || idx.db == nil || strings.TrimSpace(shard) == "" {
		return out
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()
	rows, err := rdb.QueryContext(ctx, `SELECT seq FROM paused_notes WHERE shard = ?`, strings.TrimSpace(shard))
	if err != nil {
		return out
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var seq int64
		if rows.Scan(&seq) == nil && seq > 0 {
			out[seq] = true
		}
	}
	if rows.Err() != nil {
		return out
	}
	return out
}

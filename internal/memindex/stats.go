package memindex

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// WorkImpactStats summarizes tangible local value produced by Nektar's automatic work capture
// and cross-agent memory reuse.
type WorkImpactStats struct {
	TotalSessions       int    `json:"totalSessions"`
	VerifiedTotal       int    `json:"verifiedTotal"`
	VerifiedToday       int    `json:"verifiedToday"`
	DiscardedToday      int    `json:"discardedToday"`
	TotalReuses         int    `json:"totalReuses"`
	EstimatedSavedSteps int    `json:"estimatedSavedSteps"`
	LatestSessionID     string `json:"latestSessionId,omitempty"`
	LatestTitle         string `json:"latestTitle,omitempty"`
	LatestClient        string `json:"latestClient,omitempty"`
	LatestSpace         string `json:"latestSpace,omitempty"`
}

// WorkImpactStats aggregates real reuse counts, today's verified fixes & discarded dead-ends,
// and the newest shareable work capsule for the bare `nektar-memory` live pulse.
func (idx *Index) WorkImpactStats(ctx context.Context) (*WorkImpactStats, error) {
	out := &WorkImpactStats{}
	if idx == nil || idx.db == nil {
		return out, nil
	}
	cutoff := time.Now().Add(-24 * time.Hour).Unix()
	rdb, unlock := idx.db.ReadConn()
	defer unlock()

	_ = rdb.QueryRowContext(ctx, `
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN promoted_seq > 0 OR memory_layer >= 3 THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN (promoted_seq > 0 OR memory_layer >= 3) AND updated_unix >= ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN LOWER(quality_tier) = 'discarded' AND updated_unix >= ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(reuse_count), 0),
			COALESCE(SUM(CASE WHEN reuse_count > 0 THEN reuse_count * CASE WHEN saved_steps_est > 0 THEN saved_steps_est ELSE 3 END ELSE saved_steps_est END), 0)
		FROM session_capsules`, cutoff, cutoff).Scan(
		&out.TotalSessions,
		&out.VerifiedTotal,
		&out.VerifiedToday,
		&out.DiscardedToday,
		&out.TotalReuses,
		&out.EstimatedSavedSteps,
	)

	var sid, goal, client, space string
	err := rdb.QueryRowContext(ctx, `
		SELECT session_id, prompt_goal, client, space
		FROM session_capsules
		WHERE LOWER(quality_tier) != 'discarded'
		ORDER BY (CASE WHEN promoted_seq > 0 THEN 1 ELSE 0 END) DESC, updated_unix DESC
		LIMIT 1`).Scan(&sid, &goal, &client, &space)
	if err == nil {
		out.LatestSessionID = strings.TrimSpace(sid)
		out.LatestClient = strings.TrimSpace(client)
		out.LatestSpace = strings.TrimSpace(space)
		title := strings.TrimSpace(goal)
		if first, _, ok := strings.Cut(title, "\n"); ok {
			title = strings.TrimSpace(first)
		}
		if title == "" {
			title = out.LatestSessionID
		}
		out.LatestTitle = title
	}
	return out, nil
}

// UnmarkSessionPromoted reverts a session capsule from Layer 3 back to Layer 2 working state
// when its auto-promoted note is undone inside the 5-minute GraceQueue window.
func (idx *Index) UnmarkSessionPromoted(ctx context.Context, space string, promotedSeq int64) error {
	if idx == nil || idx.db == nil || promotedSeq <= 0 {
		return nil
	}
	return idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`UPDATE session_capsules
			 SET promoted_seq = 0,
			     memory_layer = 2,
			     quality_tier = 'working',
			     receipt_token = '',
			     updated_unix = ?
			 WHERE space = ? AND promoted_seq = ?`,
			time.Now().Unix(), strings.TrimSpace(space), promotedSeq)
		return err
	})
}

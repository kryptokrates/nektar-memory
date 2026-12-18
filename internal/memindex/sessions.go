package memindex

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// SessionCapsuleCap bounds the local passive coding-session ring so disk usage stays bounded.
const SessionCapsuleCap = 10_000

// ErrSessionNotFound indicates a requested session_id does not exist in session_capsules.
var ErrSessionNotFound = errors.New("memindex: session capsule not found")

// SessionCapsule stores one secret-scrubbed, zero-LLM passive coding-session summary.
// Capsules live strictly in local SQLite FTS5 and never pollute main Brain Markdown files
// or Space .zip exports unless explicitly promoted by the user.
type SessionCapsule struct {
	SessionID      string   `json:"sessionId"`
	Client         string   `json:"client"`
	Space          string   `json:"space"`
	CWD            string   `json:"cwd,omitempty"`
	Branch         string   `json:"branch,omitempty"`
	PromptGoal     string   `json:"promptGoal"`
	FilesTouched   []string `json:"filesTouched,omitempty"`
	CommandsRun    []string `json:"commandsRun,omitempty"`
	OutcomeSummary string   `json:"outcomeSummary,omitempty"`
	ToolCount      int      `json:"toolCount"`
	PromotedSeq    int64    `json:"promotedSeq,omitempty"`
	CreatedUnix    int64    `json:"createdAt"`
	UpdatedUnix    int64    `json:"updatedAt"`
	Rank           float64  `json:"rank,omitempty"`
}

// FormatMarkdown renders a SessionCapsule as a clean, human-readable Markdown note for recall or promotion.
func (c SessionCapsule) FormatMarkdown() string {
	var sb strings.Builder
	ts := time.Unix(c.UpdatedUnix, 0).UTC().Format("2006-01-02 15:04 UTC")
	sb.WriteString("# Coding Session — ")
	if goal := strings.TrimSpace(c.PromptGoal); goal != "" {
		firstLine, _, _ := strings.Cut(goal, "\n")
		if len(firstLine) > 84 {
			firstLine = firstLine[:81] + "..."
		}
		sb.WriteString(firstLine)
	} else {
		sb.WriteString(c.SessionID)
	}
	sb.WriteString("\n\n")
	fmt.Fprintf(&sb, "- **Session:** `%s` (`%s`, %s)\n", c.SessionID, c.Client, ts)
	if c.Branch != "" {
		fmt.Fprintf(&sb, "- **Branch:** `%s`\n", c.Branch)
	}
	if len(c.FilesTouched) > 0 {
		sb.WriteString("- **Files Touched:** `")
		sb.WriteString(strings.Join(c.FilesTouched, "`, `"))
		sb.WriteString("`\n")
	}
	if len(c.CommandsRun) > 0 {
		sb.WriteString("- **Commands:** `")
		sb.WriteString(strings.Join(c.CommandsRun, "` · `"))
		sb.WriteString("`\n")
	}
	if strings.TrimSpace(c.PromptGoal) != "" {
		sb.WriteString("\n## Goal\n\n")
		sb.WriteString(strings.TrimSpace(c.PromptGoal))
		sb.WriteString("\n")
	}
	if strings.TrimSpace(c.OutcomeSummary) != "" {
		sb.WriteString("\n## Outcome\n\n")
		sb.WriteString(strings.TrimSpace(c.OutcomeSummary))
		sb.WriteString("\n")
	}
	return sb.String()
}

func dedupBoundedStrings(existing, incoming []string, capN int) []string {
	seen := make(map[string]bool, len(existing)+len(incoming))
	out := make([]string, 0, len(existing)+len(incoming))
	for _, list := range [][]string{existing, incoming} {
		for _, raw := range list {
			s := strings.TrimSpace(raw)
			if s == "" || seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
			if capN > 0 && len(out) >= capN {
				return out
			}
		}
	}
	return out
}

// UpsertSessionCapsule inserts or merges a passive coding-session capsule and refreshes its FTS5 index row.
func (idx *Index) UpsertSessionCapsule(ctx context.Context, cap SessionCapsule) error {
	if idx == nil || idx.db == nil {
		return nil
	}
	sid := strings.TrimSpace(cap.SessionID)
	if sid == "" {
		return fmt.Errorf("memindex: sessionId is required")
	}
	space := strings.TrimSpace(cap.Space)
	if space == "" {
		space = "personal"
	}
	client := strings.TrimSpace(cap.Client)
	if client == "" {
		client = "agent"
	}
	now := time.Now().Unix()
	if cap.UpdatedUnix <= 0 {
		cap.UpdatedUnix = now
	}
	if cap.CreatedUnix <= 0 {
		cap.CreatedUnix = cap.UpdatedUnix
	}

	return idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		var prevFilesJSON, prevCmdsJSON, prevGoal, prevOutcome, prevBranch, prevCWD string
		var prevTools int
		var prevPromoted, prevCreated int64
		err := tx.QueryRowContext(ctx,
			`SELECT cwd, branch, prompt_goal, files_touched, commands_run, outcome_summary, tool_count, promoted_seq, created_unix
			 FROM session_capsules WHERE session_id = ?`, sid).
			Scan(&prevCWD, &prevBranch, &prevGoal, &prevFilesJSON, &prevCmdsJSON, &prevOutcome, &prevTools, &prevPromoted, &prevCreated)
		if err == nil {
			var pf, pc []string
			_ = json.Unmarshal([]byte(prevFilesJSON), &pf)
			_ = json.Unmarshal([]byte(prevCmdsJSON), &pc)
			cap.FilesTouched = dedupBoundedStrings(pf, cap.FilesTouched, 40)
			cap.CommandsRun = dedupBoundedStrings(pc, cap.CommandsRun, 25)
			if strings.TrimSpace(cap.PromptGoal) == "" {
				cap.PromptGoal = prevGoal
			}
			if strings.TrimSpace(cap.OutcomeSummary) == "" {
				cap.OutcomeSummary = prevOutcome
			}
			if strings.TrimSpace(cap.Branch) == "" {
				cap.Branch = prevBranch
			}
			if strings.TrimSpace(cap.CWD) == "" {
				cap.CWD = prevCWD
			}
			if cap.ToolCount < prevTools {
				cap.ToolCount = prevTools
			}
			if cap.PromotedSeq == 0 {
				cap.PromotedSeq = prevPromoted
			}
			if prevCreated > 0 {
				cap.CreatedUnix = prevCreated
			}
		} else {
			cap.FilesTouched = dedupBoundedStrings(nil, cap.FilesTouched, 40)
			cap.CommandsRun = dedupBoundedStrings(nil, cap.CommandsRun, 25)
		}

		filesJSON, _ := json.Marshal(cap.FilesTouched)
		cmdsJSON, _ := json.Marshal(cap.CommandsRun)

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO session_capsules(
				session_id, client, space, cwd, branch, prompt_goal, files_touched, commands_run,
				outcome_summary, tool_count, promoted_seq, created_unix, updated_unix
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(session_id) DO UPDATE SET
				client = excluded.client,
				space = excluded.space,
				cwd = excluded.cwd,
				branch = excluded.branch,
				prompt_goal = excluded.prompt_goal,
				files_touched = excluded.files_touched,
				commands_run = excluded.commands_run,
				outcome_summary = excluded.outcome_summary,
				tool_count = excluded.tool_count,
				promoted_seq = excluded.promoted_seq,
				updated_unix = excluded.updated_unix`,
			sid, client, space, strings.TrimSpace(cap.CWD), strings.TrimSpace(cap.Branch),
			strings.TrimSpace(cap.PromptGoal), string(filesJSON), string(cmdsJSON),
			strings.TrimSpace(cap.OutcomeSummary), cap.ToolCount, cap.PromotedSeq,
			cap.CreatedUnix, cap.UpdatedUnix,
		); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `DELETE FROM session_capsules_fts WHERE session_id = ?`, sid); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO session_capsules_fts(session_id, space, prompt_goal, files_touched, commands_run, outcome_summary)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			sid, space, strings.TrimSpace(cap.PromptGoal),
			strings.Join(cap.FilesTouched, " "),
			strings.Join(cap.CommandsRun, " "),
			strings.TrimSpace(cap.OutcomeSummary),
		); err != nil {
			return err
		}

		// Ring-buffer pruning for old unpromoted sessions beyond SessionCapsuleCap.
		_, err = tx.ExecContext(ctx,
			`DELETE FROM session_capsules WHERE session_id NOT IN (
				SELECT session_id FROM session_capsules ORDER BY updated_unix DESC LIMIT ?
			)`, SessionCapsuleCap)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx,
			`DELETE FROM session_capsules_fts WHERE session_id NOT IN (SELECT session_id FROM session_capsules)`)
		return err
	})
}

func scanSessionCapsuleRow(scanner interface{ Scan(dest ...any) error }, includeRank bool) (SessionCapsule, error) {
	var c SessionCapsule
	var filesJSON, cmdsJSON string
	var err error
	if includeRank {
		err = scanner.Scan(
			&c.SessionID, &c.Client, &c.Space, &c.CWD, &c.Branch, &c.PromptGoal,
			&filesJSON, &cmdsJSON, &c.OutcomeSummary, &c.ToolCount, &c.PromotedSeq,
			&c.CreatedUnix, &c.UpdatedUnix, &c.Rank,
		)
	} else {
		err = scanner.Scan(
			&c.SessionID, &c.Client, &c.Space, &c.CWD, &c.Branch, &c.PromptGoal,
			&filesJSON, &cmdsJSON, &c.OutcomeSummary, &c.ToolCount, &c.PromotedSeq,
			&c.CreatedUnix, &c.UpdatedUnix,
		)
	}
	if err != nil {
		return SessionCapsule{}, err
	}
	_ = json.Unmarshal([]byte(filesJSON), &c.FilesTouched)
	_ = json.Unmarshal([]byte(cmdsJSON), &c.CommandsRun)
	return c, nil
}

// SearchSessions performs BM25 FTS5 search over captured coding sessions (or lists newest sessions when query == "").
func (idx *Index) SearchSessions(ctx context.Context, query, space string, limit int) ([]SessionCapsule, error) {
	if idx == nil || idx.db == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}
	sp := strings.TrimSpace(space)
	ftsQ := buildFTSQuery(query)

	rdb, unlock := idx.db.ReadConn()
	defer unlock()

	var (
		rows *sql.Rows
		err  error
	)
	if ftsQ == "" {
		if sp != "" {
			rows, err = rdb.QueryContext(ctx,
				`SELECT session_id, client, space, cwd, branch, prompt_goal, files_touched, commands_run,
				        outcome_summary, tool_count, promoted_seq, created_unix, updated_unix
				 FROM session_capsules WHERE space = ? ORDER BY updated_unix DESC LIMIT ?`, sp, limit)
		} else {
			rows, err = rdb.QueryContext(ctx,
				`SELECT session_id, client, space, cwd, branch, prompt_goal, files_touched, commands_run,
				        outcome_summary, tool_count, promoted_seq, created_unix, updated_unix
				 FROM session_capsules ORDER BY updated_unix DESC LIMIT ?`, limit)
		}
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []SessionCapsule
		for rows.Next() {
			if c, sErr := scanSessionCapsuleRow(rows, false); sErr == nil {
				out = append(out, c)
			}
		}
		return out, rows.Err()
	}

	if sp != "" {
		rows, err = rdb.QueryContext(ctx,
			`SELECT c.session_id, c.client, c.space, c.cwd, c.branch, c.prompt_goal, c.files_touched, c.commands_run,
			        c.outcome_summary, c.tool_count, c.promoted_seq, c.created_unix, c.updated_unix,
			        bm25(session_capsules_fts) AS r
			 FROM session_capsules_fts
			 JOIN session_capsules c ON c.session_id = session_capsules_fts.session_id
			 WHERE session_capsules_fts MATCH ? AND c.space = ?
			 ORDER BY r ASC, c.updated_unix DESC LIMIT ?`, ftsQ, sp, limit)
	} else {
		rows, err = rdb.QueryContext(ctx,
			`SELECT c.session_id, c.client, c.space, c.cwd, c.branch, c.prompt_goal, c.files_touched, c.commands_run,
			        c.outcome_summary, c.tool_count, c.promoted_seq, c.created_unix, c.updated_unix,
			        bm25(session_capsules_fts) AS r
			 FROM session_capsules_fts
			 JOIN session_capsules c ON c.session_id = session_capsules_fts.session_id
			 WHERE session_capsules_fts MATCH ?
			 ORDER BY r ASC, c.updated_unix DESC LIMIT ?`, ftsQ, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SessionCapsule
	for rows.Next() {
		if c, sErr := scanSessionCapsuleRow(rows, true); sErr == nil {
			out = append(out, c)
		}
	}
	return out, rows.Err()
}

// GetSessionCapsule fetches a single SessionCapsule by session_id.
func (idx *Index) GetSessionCapsule(ctx context.Context, sessionID string) (*SessionCapsule, error) {
	if idx == nil || idx.db == nil {
		return nil, ErrSessionNotFound
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()
	row := rdb.QueryRowContext(ctx,
		`SELECT session_id, client, space, cwd, branch, prompt_goal, files_touched, commands_run,
		        outcome_summary, tool_count, promoted_seq, created_unix, updated_unix
		 FROM session_capsules WHERE session_id = ?`, strings.TrimSpace(sessionID))
	c, err := scanSessionCapsuleRow(row, false)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrSessionNotFound
		}
		return nil, err
	}
	return &c, nil
}

// MarkSessionPromoted records the durable Space fragment seq created when a session capsule is promoted.
func (idx *Index) MarkSessionPromoted(ctx context.Context, sessionID string, promotedSeq int64) error {
	if idx == nil || idx.db == nil {
		return nil
	}
	return idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE session_capsules SET promoted_seq = ?, updated_unix = ? WHERE session_id = ?`,
			promotedSeq, time.Now().Unix(), strings.TrimSpace(sessionID))
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return ErrSessionNotFound
		}
		return nil
	})
}

// DeleteSessionCapsule deletes a session capsule from both session_capsules and session_capsules_fts.
func (idx *Index) DeleteSessionCapsule(ctx context.Context, sessionID string) error {
	if idx == nil || idx.db == nil {
		return nil
	}
	sid := strings.TrimSpace(sessionID)
	return idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM session_capsules_fts WHERE session_id = ?`, sid); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM session_capsules WHERE session_id = ?`, sid)
		return err
	})
}

// CountSessions returns the total number of stored session capsules (optionally scoped to space).
func (idx *Index) CountSessions(ctx context.Context, space string) int {
	if idx == nil || idx.db == nil {
		return 0
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()
	var n int
	if sp := strings.TrimSpace(space); sp != "" {
		_ = rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM session_capsules WHERE space = ?`, sp).Scan(&n)
	} else {
		_ = rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM session_capsules`).Scan(&n)
	}
	return n
}

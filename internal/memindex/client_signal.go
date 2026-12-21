package memindex

import (
	"context"
	"strings"
)

// ClientSignal summarizes the latest hook-driven activity recorded for a coding agent
// in session_capsules (no extra write path or table required).
type ClientSignal struct {
	Client     string `json:"client"`
	LastSeenAt int64  `json:"lastSeenAt"` // unix milliseconds (matches dock.ClientStatus.LastSeenAt)
	Sessions   int64  `json:"sessions"`
}

// CanonicalClientID maps session_capsules.client values (including "dock:<id>" or provider
// aliases like "claude-code") onto canonical dock client IDs.
func CanonicalClientID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "dock:")
	switch s {
	case "claude-code", "claude_code", "claudecode":
		return "claude"
	case "vscode-copilot", "vscode_copilot":
		return "vscode"
	case "copilot-cli", "copilot_cli", "github-copilot":
		return "copilot"
	case "hermes-agent", "hermes_agent":
		return "hermes"
	case "open-claw", "open_claw":
		return "openclaw"
	case "gemini-cli", "gemini_cli":
		return "gemini"
	case "codex-cli", "codex_cli":
		return "codex"
	case "open-bot", "open_bot":
		return "openbot"
	default:
		return s
	}
}

func unixToMillis(ts int64) int64 {
	if ts <= 0 {
		return 0
	}
	if ts > 1_000_000_000_000 { // already milliseconds
		return ts
	}
	return ts * 1000
}

// ClientSignals aggregates latest hook update timestamps and session counts per canonical client ID.
func (ix *Index) ClientSignals(ctx context.Context) ([]ClientSignal, error) {
	if ix == nil || ix.db == nil {
		return nil, nil
	}
	rdb, unlock := ix.db.ReadConn()
	defer unlock()
	rows, err := rdb.QueryContext(ctx, `
		SELECT client, MAX(updated_unix), COUNT(*)
		FROM session_capsules
		WHERE TRIM(client) <> ''
		GROUP BY client
	`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	merged := make(map[string]*ClientSignal)
	for rows.Next() {
		var rawClient string
		var maxUpdated, count int64
		if err := rows.Scan(&rawClient, &maxUpdated, &count); err != nil {
			return nil, err
		}
		id := CanonicalClientID(rawClient)
		if id == "" {
			continue
		}
		ms := unixToMillis(maxUpdated)
		if existing, ok := merged[id]; ok {
			if ms > existing.LastSeenAt {
				existing.LastSeenAt = ms
			}
			existing.Sessions += count
		} else {
			merged[id] = &ClientSignal{
				Client:     id,
				LastSeenAt: ms,
				Sessions:   count,
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]ClientSignal, 0, len(merged))
	for _, sig := range merged {
		out = append(out, *sig)
	}
	return out, nil
}

package memindex

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
)

// TransitionFailureCell counts how often a session transitioned from its last successful
// state directly into its first upstream failure (Hamel Husain Evals FAQ: transition failure matrix).
type TransitionFailureCell struct {
	FromState string `json:"fromState"`
	ToState   string `json:"toState"`
	Count     int    `json:"count"`
}

// TransitionFailureMatrix summarizes workflow failure hotspots across recorded session trajectories.
type TransitionFailureMatrix struct {
	TotalSessions       int                     `json:"totalSessions"`
	SessionsWithFailure int                     `json:"sessionsWithFailure"`
	Cells               []TransitionFailureCell `json:"cells"`
	TopHotspot          string                  `json:"topHotspot,omitempty"`
}

func isTrajectoryFailureKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "verify_fail", "verify_noop", "gate_denied":
		return true
	default:
		return false
	}
}

func normalizeTrajectoryStage(kind string) string {
	s := strings.ToLower(strings.TrimSpace(kind))
	if s == "" {
		return "start"
	}
	return s
}

// BuildTransitionFailureMatrix extracts only the FIRST upstream failure transition
// (lastSuccessState -> firstFailureState) from each session trajectory.
func BuildTransitionFailureMatrix(trajectories [][]CapsuleTrajectoryStep) TransitionFailureMatrix {
	out := TransitionFailureMatrix{
		TotalSessions: len(trajectories),
		Cells:         []TransitionFailureCell{},
	}
	counts := make(map[[2]string]int)
	for _, steps := range trajectories {
		lastOK := "start"
		for _, st := range steps {
			kind := normalizeTrajectoryStage(st.Kind)
			if isTrajectoryFailureKind(kind) {
				key := [2]string{lastOK, kind}
				counts[key]++
				out.SessionsWithFailure++
				break // first upstream failure only (downstream errors cascade)
			}
			lastOK = kind
		}
	}
	for k, c := range counts {
		out.Cells = append(out.Cells, TransitionFailureCell{
			FromState: k[0],
			ToState:   k[1],
			Count:     c,
		})
	}
	sort.Slice(out.Cells, func(i, j int) bool {
		if out.Cells[i].Count != out.Cells[j].Count {
			return out.Cells[i].Count > out.Cells[j].Count
		}
		if out.Cells[i].FromState != out.Cells[j].FromState {
			return out.Cells[i].FromState < out.Cells[j].FromState
		}
		return out.Cells[i].ToState < out.Cells[j].ToState
	})
	if len(out.Cells) > 0 {
		top := out.Cells[0]
		out.TopHotspot = top.FromState + " -> " + top.ToState
	}
	return out
}

// TransitionFailureMatrix queries stored session_capsules trajectories and aggregates failure hotspots.
func (idx *Index) TransitionFailureMatrix(ctx context.Context, space string) (*TransitionFailureMatrix, error) {
	empty := &TransitionFailureMatrix{Cells: []TransitionFailureCell{}}
	if idx == nil || idx.db == nil {
		return empty, nil
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()

	sp := strings.TrimSpace(space)
	query := `SELECT trajectory_json FROM session_capsules`
	var qArgs []any
	if sp != "" {
		query += ` WHERE space = ?`
		qArgs = append(qArgs, sp)
	}
	rows, err := rdb.QueryContext(ctx, query, qArgs...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var rawList []string
	for rows.Next() {
		var raw string
		if sErr := rows.Scan(&raw); sErr == nil {
			rawList = append(rawList, raw)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	trajs := make([][]CapsuleTrajectoryStep, 0, len(rawList))
	for _, raw := range rawList {
		var steps []CapsuleTrajectoryStep
		if strings.TrimSpace(raw) != "" && strings.TrimSpace(raw) != "[]" {
			_ = json.Unmarshal([]byte(raw), &steps)
		}
		trajs = append(trajs, steps)
	}
	mat := BuildTransitionFailureMatrix(trajs)
	return &mat, nil
}

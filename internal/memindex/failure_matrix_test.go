package memindex

import (
	"context"
	"testing"

	"github.com/kryptokrates/nektar-core/store"
)

func TestTransitionFailureMatrix_CountsFirstUpstreamFailureOnly(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	idx, err := New(db)
	if err != nil {
		t.Fatalf("memindex.New: %v", err)
	}

	capsules := []SessionCapsule{
		{
			SessionID: "s1", Client: "claude", Space: "app", PromptGoal: "fix 1",
			IncomingSteps: []CapsuleTrajectoryStep{
				{Step: 1, Kind: "research"},
				{Step: 2, Kind: "file_edit"},
				{Step: 3, Kind: "verify_fail"},
				{Step: 4, Kind: "gate_denied"}, // cascading downstream failure MUST NOT be double-counted
			},
		},
		{
			SessionID: "s2", Client: "codex", Space: "app", PromptGoal: "fix 2",
			IncomingSteps: []CapsuleTrajectoryStep{
				{Step: 1, Kind: "file_edit"},
				{Step: 2, Kind: "verify_fail"},
			},
		},
		{
			SessionID: "s3", Client: "cursor", Space: "app", PromptGoal: "fix 3",
			IncomingSteps: []CapsuleTrajectoryStep{
				{Step: 1, Kind: "file_edit"},
				{Step: 2, Kind: "verify_noop"},
			},
		},
		{
			SessionID: "s4", Client: "claude", Space: "app", PromptGoal: "clean win",
			IncomingSteps: []CapsuleTrajectoryStep{
				{Step: 1, Kind: "file_edit"},
				{Step: 2, Kind: "verify_pass"},
			},
		},
	}
	for _, sc := range capsules {
		if err := idx.UpsertSessionCapsule(ctx, sc); err != nil {
			t.Fatalf("upsert %s: %v", sc.SessionID, err)
		}
	}

	mat, err := idx.TransitionFailureMatrix(ctx, "app")
	if err != nil {
		t.Fatalf("TransitionFailureMatrix: %v", err)
	}
	if mat.TotalSessions != 4 || mat.SessionsWithFailure != 3 {
		t.Fatalf("expected total=4 failing=3, got %+v", mat)
	}
	if mat.TopHotspot != "file_edit -> verify_fail" || len(mat.Cells) != 2 {
		t.Fatalf("unexpected matrix hotspots: %+v", mat)
	}
	if mat.Cells[0].Count != 2 || mat.Cells[1].FromState != "file_edit" || mat.Cells[1].ToState != "verify_noop" || mat.Cells[1].Count != 1 {
		t.Fatalf("unexpected cell counts: %+v", mat.Cells)
	}
}

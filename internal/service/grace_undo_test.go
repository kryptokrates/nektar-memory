package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

func TestGraceUndoCancelsAutoPromotedWorkAndUpdatesImpactStats(t *testing.T) {
	ctx := context.Background()
	app, err := Open(ctx, Config{
		DataDir: t.TempDir(),
		Network: "memory",
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	if err := app.Index.UpsertSessionCapsule(ctx, memindex.SessionCapsule{
		SessionID:        "sess-undo-1",
		Client:           "claude",
		Space:            "project/demo",
		PromptGoal:       "Fix retry jitter calculation",
		ResearchSteps:    []string{"retry.go"},
		FilesModified:    []string{"retry.go"},
		VerificationRuns: []string{"go test ./... (pass)"},
		OutcomeSummary:   "Capped exponential backoff jitter at 5s.",
		ToolCount:        4,
		SavedStepsEst:    4,
	}); err != nil {
		t.Fatalf("UpsertSessionCapsule: %v", err)
	}

	promo, promoted, err := app.AutoPromoteWorkIfEligible(ctx, "claude", "sess-undo-1")
	if err != nil || !promoted || promo == nil || promo.Seq <= 0 {
		t.Fatalf("expected auto-promotion, got promoted=%v promo=%+v err=%v", promoted, promo, err)
	}

	pending := app.ListPendingUndo()
	if len(pending) != 1 || pending[0].Seq != promo.Seq {
		t.Fatalf("expected 1 pending undo item matching seq %d, got %+v", promo.Seq, pending)
	}

	statsBefore, err := app.WorkImpactStats(ctx)
	if err != nil || statsBefore.VerifiedToday < 1 {
		t.Fatalf("expected VerifiedToday >= 1 before undo, got %+v (err=%v)", statsBefore, err)
	}

	undone, err := app.UndoPendingCapture(ctx, "")
	if err != nil || !undone.OK || undone.Seq != promo.Seq {
		t.Fatalf("UndoPendingCapture: undone=%+v err=%v", undone, err)
	}
	if len(app.ListPendingUndo()) != 0 {
		t.Fatalf("expected 0 pending undo items after undo")
	}

	capAfter, err := app.Index.GetSessionCapsule(ctx, "sess-undo-1")
	if err != nil {
		t.Fatalf("GetSessionCapsule after undo: %v", err)
	}
	if capAfter.PromotedSeq != 0 {
		t.Fatalf("expected PromotedSeq reset to 0 after undo, got %d", capAfter.PromotedSeq)
	}

	// Second undo fails cleanly with ErrNoPendingUndo.
	if _, err := app.UndoPendingCapture(ctx, ""); !errors.Is(err, ErrNoPendingUndo) {
		t.Fatalf("expected ErrNoPendingUndo when queue is empty, got %v", err)
	}
}

func TestAdoptProofCardDirectlyFromStandaloneHTML(t *testing.T) {
	ctx := context.Background()
	authorApp, err := Open(ctx, Config{DataDir: t.TempDir(), Network: "memory"})
	if err != nil {
		t.Fatalf("Open author: %v", err)
	}
	defer func() { _ = authorApp.Close() }()

	_ = authorApp.Index.UpsertSessionCapsule(ctx, memindex.SessionCapsule{
		SessionID:        "sess-html-adopt",
		Client:           "claude",
		Space:            "project/auth",
		PromptGoal:       "Fix JWT clock skew bug",
		FilesModified:    []string{"auth/jwt.go"},
		VerificationRuns: []string{"go test ./auth/... (pass)"},
		OutcomeSummary:   "Added 30s leeway for clock skew.",
		ToolCount:        3,
		SavedStepsEst:    3,
	})
	shared, err := authorApp.Share(ctx, ShareRequest{
		Space:     "project/auth",
		SessionID: "sess-html-adopt",
	})
	if err != nil {
		t.Fatalf("Share: %v", err)
	}
	cardPath := filepath.Join(t.TempDir(), DefaultProofCardFilename(shared))
	if err := os.WriteFile(cardPath, RenderStandaloneProofCardHTML(shared), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	readerApp, err := Open(ctx, Config{DataDir: t.TempDir(), Network: "memory"})
	if err != nil {
		t.Fatalf("Open reader: %v", err)
	}
	defer func() { _ = readerApp.Close() }()

	res, err := readerApp.AdoptProofCard(ctx, AdoptRequest{
		Source: cardPath,
		Space:  "team-auth",
	})
	if err != nil || !res.OK || res.Seq <= 0 {
		t.Fatalf("expected AdoptProofCard from .proof.html to succeed, got res=%+v err=%v", res, err)
	}
}

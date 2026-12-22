package service

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

func TestUnverifiedAgentNoteDecaysWhileGroundedAndOwnerNotesPersist(t *testing.T) {
	ctx := context.Background()
	repoDir := t.TempDir()
	realFile := filepath.Join(repoDir, "billing.go")
	if err := os.WriteFile(realFile, []byte("package billing\n\nconst ProdPort = 5432\n"), 0o600); err != nil {
		t.Fatalf("write realFile: %v", err)
	}

	app, err := Open(ctx, Config{
		Network:  "memory",
		InMemory: true,
		DataDir:  t.TempDir(),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	const space = "project-billing"
	app.Index.BindSpaceRepoRoot(ctx, space, repoDir)

	// 1. Agent writes an uncorroborated claim (no file anchor, no receipt).
	unverifiedRes, err := app.Remember(ctx, "claude", memengine.RememberInput{
		Shard: space,
		Text:  "The production database uses port 5433 instead of standard Postgres.",
	})
	if err != nil {
		t.Fatalf("Remember unverified: %v", err)
	}
	if basis, _, ok := app.Index.GetNoteEpistemicBasis(ctx, space, unverifiedRes.Seq); !ok || basis != memindex.EpistemicAgentUnverified {
		t.Fatalf("expected agent_unverified basis, got ok=%v basis=%q", ok, basis)
	}

	// 2. Agent writes a file-grounded note citing billing.go.
	groundedRes, err := app.Remember(ctx, "claude", memengine.RememberInput{
		Shard: space,
		Text:  "Verified in billing.go that ProdPort is 5432.",
	})
	if err != nil {
		t.Fatalf("Remember grounded: %v", err)
	}
	if basis, _, ok := app.Index.GetNoteEpistemicBasis(ctx, space, groundedRes.Seq); !ok || basis != memindex.EpistemicGrounded {
		t.Fatalf("expected grounded basis, got ok=%v basis=%q", ok, basis)
	}

	// 3. Human owner writes an architectural preference via CLI (no file anchor needed).
	ownerRes, err := app.Remember(ctx, "owner", memengine.RememberInput{
		Shard: space,
		Text:  "Always prefer Postgres read-replicas for analytics reporting.",
	})
	if err != nil {
		t.Fatalf("Remember owner: %v", err)
	}
	if basis, _, ok := app.Index.GetNoteEpistemicBasis(ctx, space, ownerRes.Seq); !ok || basis != memindex.EpistemicOwnerAsserted {
		t.Fatalf("expected owner_asserted basis, got ok=%v basis=%q", ok, basis)
	}

	// Advance clock by 15 days (> 14-day DefaultUnverifiedAgentNoteTTL).
	future := time.Now().Add(15 * 24 * time.Hour)
	app.Index.NowFunc = func() time.Time { return future }

	// Default Recall (ExcludeStale=false) annotates the aged unverified agent claim with a warning banner!
	items, err := app.Recall(ctx, RecallOptions{
		ClientID: "cursor",
		Space:    space,
		Query:    "database port ProdPort replicas",
		CWD:      repoDir,
		Limit:    10,
	})
	if err != nil {
		t.Fatalf("Recall: %v", err)
	}
	var sawUnverifiedBanner, sawGroundedClean, sawOwnerClean bool
	for _, it := range items {
		switch it.Seq {
		case unverifiedRes.Seq:
			if !strings.Contains(it.Text, "UNVERIFIED AGENT CLAIM") {
				t.Fatalf("expected aged unverified warning banner on seq %d, got %q", it.Seq, it.Text)
			}
			sawUnverifiedBanner = true
		case groundedRes.Seq:
			if strings.Contains(it.Text, "[⚠") {
				t.Fatalf("expected grounded note to remain fresh without warning, got %q", it.Text)
			}
			sawGroundedClean = true
		case ownerRes.Seq:
			if strings.Contains(it.Text, "[⚠") {
				t.Fatalf("expected owner note to remain timeless without warning, got %q", it.Text)
			}
			sawOwnerClean = true
		}
	}
	if !sawUnverifiedBanner || !sawGroundedClean || !sawOwnerClean {
		t.Fatalf("missing expected recall outcomes: unverified=%v grounded=%v owner=%v", sawUnverifiedBanner, sawGroundedClean, sawOwnerClean)
	}

	// ExcludeStale=true suppresses aged unverified agent claims while keeping grounded & owner notes!
	filtered, err := app.Recall(ctx, RecallOptions{
		ClientID:     "hermes",
		Space:        space,
		Query:        "database port ProdPort replicas",
		CWD:          repoDir,
		ExcludeStale: true,
		Limit:        10,
	})
	if err != nil {
		t.Fatalf("Recall(ExcludeStale): %v", err)
	}
	for _, it := range filtered {
		if it.Seq == unverifiedRes.Seq {
			t.Fatalf("expected aged agent_unverified seq %d to be excluded under ExcludeStale", it.Seq)
		}
	}

	// 4. ConfirmNote upgrades the note to owner_asserted so it re-enters ExcludeStale recall without warnings!
	if err := app.ConfirmNote(ctx, "owner", space, unverifiedRes.Seq); err != nil {
		t.Fatalf("ConfirmNote: %v", err)
	}
	confirmedRecall, err := app.Recall(ctx, RecallOptions{
		ClientID:     "hermes",
		Space:        space,
		Query:        "port 5433",
		CWD:          repoDir,
		ExcludeStale: true,
		Limit:        10,
	})
	if err != nil {
		t.Fatalf("Recall after ConfirmNote: %v", err)
	}
	foundConfirmed := false
	for _, it := range confirmedRecall {
		if it.Seq == unverifiedRes.Seq {
			foundConfirmed = true
			if strings.Contains(it.Text, "UNVERIFIED AGENT CLAIM") {
				t.Fatalf("expected confirmed note to carry no warning banner, got %q", it.Text)
			}
		}
	}
	if !foundConfirmed {
		t.Fatal("expected confirmed note to return in ExcludeStale recall")
	}

	// 5. Append-only Supersede replaces the wrong port 5433 note with corrected port 5432, hiding oldSeq from Recall
	// while keeping the old fragment intact in SQLite for historical audit!
	supRes, err := app.Supersede(ctx, "owner", space, unverifiedRes.Seq, "Production Postgres listens on standard port 5432.", "verified against live cluster config")
	if err != nil {
		t.Fatalf("Supersede: %v", err)
	}
	if !supRes.OK || supRes.Disposition != "superseded" || supRes.SupersededBySeq <= unverifiedRes.Seq {
		t.Fatalf("unexpected SupersedeResult: %+v", supRes)
	}
	afterSup, err := app.Recall(ctx, RecallOptions{
		ClientID: "claude",
		Space:    space,
		Query:    "Postgres port",
		CWD:      repoDir,
		Limit:    10,
	})
	if err != nil {
		t.Fatalf("Recall after Supersede: %v", err)
	}
	sawNew := false
	for _, it := range afterSup {
		if it.Seq == unverifiedRes.Seq {
			t.Fatalf("superseded seq %d leaked into active Recall!", it.Seq)
		}
		if it.Seq == supRes.SupersededBySeq {
			sawNew = true
		}
	}
	if !sawNew {
		t.Fatalf("expected superseding seq %d in active Recall", supRes.SupersededBySeq)
	}
	// Historical fragment remains non-forgotten in append-only store for audit replay!
	histRec, err := app.DB.GetFragment(space, unverifiedRes.Seq)
	if err != nil || histRec.Forgotten {
		t.Fatalf("expected superseded fragment %d to remain preserved in append-only history (err=%v forgotten=%v)", unverifiedRes.Seq, err, histRec.Forgotten)
	}
}

package service

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/memengine"
)

func TestHarvestSpaceSecretsScansPathlessAndCustomPathFragments(t *testing.T) {
	ctx := context.Background()
	app, err := Open(ctx, Config{
		DataDir:  filepath.Join(t.TempDir(), "data"),
		Network:  "memory",
		InMemory: true,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = app.Close() }()
	synthKey := "sk-" + "proj-" + strings.Repeat("aB3", 14)

	// Commit a pathless fragment containing an inline synthetic key — previously skipped by .md path gating.
	res, err := app.Remember(ctx, "owner", memengine.RememberInput{
		Shard: "proj-harvest",
		Text:  "API key for staging: " + synthKey,
		Level: memengine.DefaultPrivateNoteLevel,
	})
	if err != nil {
		t.Fatalf("Remember: %v", err)
	}
	// Remember siphons inline secrets unconditionally via HarvestFragmentText.
	recalled, rErr := app.Engine.Recall(ctx, memengine.RecallInput{
		Shard:                "proj-harvest",
		Branch:               "main",
		Limit:                10,
		AllowUnanchoredDraft: true,
		Principal:            memengine.OwnerPrincipal(),
	})
	if rErr != nil {
		t.Fatalf("Recall: %v", rErr)
	}
	for _, fr := range recalled {
		if fr.Seq == res.Seq && strings.Contains(fr.Text, synthKey) {
			t.Fatalf("expected inline secret to be harvested on Remember, got raw text: %q", fr.Text)
		}
	}

	// Also commit a raw non-.md fragment directly via Engine.Remember to prove HarvestSpaceSecrets scans it without path gating.
	synthKey2 := "sk-" + "live_" + strings.Repeat("x9Z", 12)
	if _, err := app.Engine.Remember(ctx, memengine.RememberInput{
		Shard: "proj-harvest",
		Path:  "raw/no-md-extension.txt",
		Text:  "Legacy secret: " + synthKey2,
		Level: memengine.DefaultPrivateNoteLevel,
	}); err != nil {
		t.Fatalf("Engine.Remember raw: %v", err)
	}
	rep, err := app.HarvestSpaceSecrets(ctx, "proj-harvest", "main", false)
	if err != nil {
		t.Fatalf("HarvestSpaceSecrets: %v", err)
	}
	if rep.FilesScanned < 2 || rep.SecretsVaulted == 0 {
		t.Fatalf("expected HarvestSpaceSecrets to scan non-.md fragment and vault secret, got %+v", rep)
	}
}

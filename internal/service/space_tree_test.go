package service

import (
	"context"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/memengine"

	"github.com/kryptokrates/nektar-memory/internal/spacesync"
)

func TestSpaceTreeFoldsSectionsAttributesWritersAndGatesLockedReads(t *testing.T) {
	ctx := context.Background()
	app := openTestMemoryApp(t)
	const space = "tree-demo"

	if _, err := app.Remember(ctx, "claude", memengine.RememberInput{
		Shard: space, Path: "notes/guide.md", Text: "# Guide\n\n## Setup\nRun the installer.\n\n## Usage\nPress n to save.", Level: 25,
	}); err != nil {
		t.Fatalf("Remember guide: %v", err)
	}
	if _, err := app.Remember(ctx, "hermes", memengine.RememberInput{
		Shard: space, Path: "secrets/bank.md", Text: "IBAN CH93 TREE-SECRET", Level: memengine.LockedNoteLevel,
	}); err != nil {
		t.Fatalf("Remember locked: %v", err)
	}

	view, err := app.SpaceTree(ctx, space, "", 0)
	if err != nil {
		t.Fatalf("SpaceTree: %v", err)
	}
	files := make(map[string]spacesync.SpaceTreeFile, len(view.Files))
	for _, f := range view.Files {
		if strings.Contains(f.Path, "#") {
			t.Fatalf("section index entry leaked into file tree: %q", f.Path)
		}
		files[f.Path] = f
	}
	guide, ok := files["notes/guide.md"]
	if !ok {
		t.Fatalf("expected notes/guide.md in tree, got %+v", view.Files)
	}
	if guide.Edits == 0 || guide.LastAuthor != "claude" {
		t.Fatalf("expected guide edited by claude, got %+v", guide)
	}
	bank, ok := files["secrets/bank.md"]
	if !ok || bank.Level < memengine.LockedNoteLevel || bank.LockedSeq <= 0 || bank.LastAuthor != "hermes" {
		t.Fatalf("expected locked secrets/bank.md written by hermes, got %+v ok=%v", bank, ok)
	}
	if len(view.Edits) == 0 || view.Edits[0].Author != "hermes" {
		t.Fatalf("expected newest edit by hermes first, got %+v", view.Edits)
	}
	for _, e := range view.Edits {
		if strings.Contains(e.Message, "mdsync:") || strings.Contains(e.Message, "lattice:") {
			t.Fatalf("internal commit message leaked into history: %q", e.Message)
		}
	}

	if _, err := app.ReadSpaceFile(ctx, space, "", "", "secrets/bank.md", false); err == nil {
		t.Fatal("expected plain file read to refuse Vault Access Level file")
	}
	locked, err := app.ReadLockedItem(ctx, space, bank.LockedSeq)
	if err != nil || !strings.Contains(locked.Text, "TREE-SECRET") {
		t.Fatalf("expected explicit owner reveal to decrypt locked file, item=%+v err=%v", locked, err)
	}
}

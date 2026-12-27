package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/kryptokrates/nektar-core/epistemic"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/importer"
	"github.com/kryptokrates/nektar-memory/internal/ingest"
	"github.com/kryptokrates/nektar-memory/internal/materialize"
)

// Ingest runs universal folder/file ingestion via internal/ingest gated by the Rules write policy,
// Secret Door harvesting, and Judge auto-sync on every committed fragment.
func (a *App) Ingest(ctx context.Context, req ingest.Request) (*ingest.Result, error) {
	if a.Judge != nil && a.Judge.PolicyGateEnabled() {
		repo := strings.TrimSpace(req.Repo)
		if repo == "" {
			repo = memengine.PersonalSpace
		}
		if _, err := a.Judge.CheckPolicyGate(ctx, "write", "ingest", repo, req.Source); err != nil {
			return nil, err
		}
	}
	svc := ingest.NewService(a.Engine).WithWriteHooks(
		func(hctx context.Context, in *memengine.RememberInput) error {
			if a.Judge != nil && a.Judge.PolicyGateEnabled() {
				if _, gErr := a.Judge.CheckPolicyGate(hctx, "write", "ingest", in.Shard, in.Path); gErr != nil {
					return gErr
				}
			}
			if in.Class != materialize.LockVaultClass && in.Class != materialize.DocSpineClass {
				in.Modality = epistemic.EpistemicModality(epistemic.StratumPrimary)
				if err := a.harvestInlineDoorsOnRemember(hctx, in); err != nil {
					return err
				}
			}
			return nil
		},
		func(hctx context.Context, in memengine.RememberInput, res *memengine.RememberResult) {
			if in.Class != materialize.LockVaultClass && in.Class != materialize.DocSpineClass && res != nil {
				a.recordRememberedEpistemicBasis(hctx, "ingest", in, res)
				a.autoSyncRememberedNoteToJudge(hctx, "ingest", in, res)
			}
		},
	)
	return svc.Run(ctx, req)
}

// ImportSource imports a Markdown or plain text file into a Space (ZIP imports removed).
func (a *App) ImportSource(ctx context.Context, sourcePath, space string, dryRun bool) (*importer.ImportReport, error) {
	raw, err := os.ReadFile(sourcePath)
	if err != nil {
		return nil, err
	}
	ext := strings.ToLower(filepath.Ext(sourcePath))
	if ext == ".zip" {
		return nil, errors.New("import: .zip archives are no longer supported; pass Markdown (.md), JSON, or plain text")
	}
	targetSpace := strings.TrimSpace(space)
	if targetSpace == "" {
		targetSpace = memengine.PersonalSpace
	}
	var cands []importer.CandidateNote
	if ext == ".md" || ext == ".markdown" || ext == ".mdc" {
		cands = importer.ParseMarkdownRuleFile(filepath.Base(sourcePath), string(raw), targetSpace, "file:"+filepath.Base(sourcePath), false)
	} else {
		cands = importer.ParsePlainTextNotesWithSource(string(raw), targetSpace, "file:"+filepath.Base(sourcePath))
	}
	return importer.CommitCandidates(ctx, appImportStore{app: a, source: "file"}, importer.FormatText, cands, []string{sourcePath}, dryRun)
}

type appImportStore struct {
	app    *App
	source string
}

func (s appImportStore) Recall(ctx context.Context, in memengine.RecallInput) ([]memengine.RecalledFragment, error) {
	return s.app.Engine.Recall(ctx, in)
}

func (s appImportStore) Remember(ctx context.Context, in memengine.RememberInput) (*memengine.RememberResult, error) {
	return s.app.Remember(ctx, "import:"+s.source, in)
}

package service

import (
	"context"
	"errors"

	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/spacesync"
)

type SyncPublicResult = spacesync.SyncPublicResult
type PublicRecallSnippet = spacesync.PublicRecallSnippet

// RecallPublicSpaceOnly returns ONLY active, unpaused Public-zone (level 0) snippets in space.
func (a *App) RecallPublicSpaceOnly(ctx context.Context, space, query string, limit int) ([]PublicRecallSnippet, error) {
	if a == nil || a.Engine == nil {
		return nil, errors.New("service: unavailable")
	}
	return spacesync.RecallPublicOnly(ctx, spacesync.NewSpaceTreeDeps(a.Engine, a.DB, a.Index), space, query, limit)
}

// SyncPublicSpaceToJudge syncs ONLY Public-zone (level 0) files of space to its Law Book shard on :18420.
func (a *App) SyncPublicSpaceToJudge(ctx context.Context, space string) (*SyncPublicResult, error) {
	if a == nil || a.Engine == nil {
		return nil, errors.New("service: unavailable")
	}
	deps := spacesync.NewSpaceTreeDeps(a.Engine, a.DB, a.Index)
	return spacesync.SyncPublicNotes(ctx, deps, spacesync.PublicSyncHooks{
		ReadPublicFile: func(c context.Context, sp, p string) (int, string, error) {
			v, err := a.ReadSpaceFile(c, sp, "", "", p, false)
			if err != nil {
				return -1, "", err
			}
			return v.Level, v.Text, nil
		},
		PushPublicNote: func(c context.Context, shard, sp, p, text string, atoms []string) error {
			if a.Judge == nil || !a.Judge.Configured() {
				return errors.New("service: Rules engine (:18420) is not configured")
			}
			ex := judgebridge.ExtractFrontmatterFacts([]byte(text))
			all := append(append([]string(nil), atoms...), ex.Atoms...)
			_, err := a.Judge.SyncFacts(c, judgebridge.SyncFactsRequest{Shard: shard, Tier: 0, Path: p, Atoms: all})
			if err != nil {
				return err
			}
			if len(ex.Assertions)+len(ex.GroundAtomsL0)+len(ex.LawBookRulesL0) > 0 {
				pub := ""
				if a.Port != nil {
					pub, _ = a.Port.SigningPubKeyHex(c)
				}
				_, err = a.Judge.SyncVerifiedILang(c, judgebridge.SyncVerifiedILangRequest{Shard: shard, Space: sp, Domain: ex.Domain, Tier: 0, Path: p, OwnerPubHex: pub, RawMarkdown: text})
			}
			return err
		},
	}, space)
}

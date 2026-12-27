package spacesync

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/materialize"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

// SyncSpaceHead reports the active `main` head commit of a user Markdown Space.
type SyncSpaceHead struct {
	Space      string `json:"space"`
	HeadCommit string `json:"headCommit"`
}

// SpaceSyncExportPayload carries an incremental or full Space sync archive ready for SyncWorker E2E chunking.
type SpaceSyncExportPayload struct {
	Space        string            `json:"space"`
	BaseCommit   string            `json:"baseCommit,omitempty"`
	HeadCommit   string            `json:"headCommit"`
	CommitCount  int               `json:"commitCount"`
	MaxLevel     int               `json:"maxLevel"`
	DomainsByHDP map[string]string `json:"domainsByHdp,omitempty"`
	PacketB64    string            `json:"packetB64"`
}

func syncMaxLevel(includeLockedVault bool) int {
	if includeLockedVault {
		return 100
	}
	return memengine.LockedNoteLevel - 1
}

// ListSyncableSpaces lists non-system user Spaces (excluding archived Spaces) with non-empty `main` heads.
func ListSyncableSpaces(ctx context.Context, eng *memengine.Service, db *store.DB, idx *memindex.Index) ([]SyncSpaceHead, error) {
	if eng == nil || db == nil {
		return nil, errors.New("spacesync: memory engine unavailable")
	}
	shards, err := eng.ListUserShards()
	if err != nil {
		return nil, err
	}
	var states map[string]string
	if idx != nil {
		states, _ = idx.ListSpaceStates(ctx)
	}
	out := make([]SyncSpaceHead, 0, len(shards))
	for _, sh := range shards {
		if memengine.IsSystemShard(sh) || states[sh] == memindex.SpaceArchived {
			continue
		}
		br, bErr := db.GetMemBranch(sh, "main")
		if bErr != nil || strings.TrimSpace(br.HeadCommit) == "" {
			continue
		}
		out = append(out, SyncSpaceHead{
			Space:      sh,
			HeadCommit: strings.TrimSpace(br.HeadCommit),
		})
	}
	return out, nil
}

// ExportSpaceSyncPacket exports a Space delta capped at Public + Context (`maxLevel=79`) by default,
// or including Vault `[!LOCK]` fragments (`maxLevel=100`) when includeLockedVault is true.
func ExportSpaceSyncPacket(ctx context.Context, eng *memengine.Service, space, sinceCommit string, includeLockedVault bool) (*SpaceSyncExportPayload, error) {
	if eng == nil {
		return nil, errors.New("spacesync: memory engine unavailable")
	}
	sp := strings.TrimSpace(space)
	if sp == "" || memengine.IsSystemShard(sp) {
		return nil, errors.New("spacesync: valid non-system space name required")
	}
	maxLvl := syncMaxLevel(includeLockedVault)
	expRes, domains, raw, err := eng.ExportOwnerSyncPacketFiltered(ctx, sp, "main", strings.TrimSpace(sinceCommit), maxLvl)
	if err != nil && strings.TrimSpace(sinceCommit) != "" {
		expRes, domains, raw, err = eng.ExportOwnerSyncPacketFiltered(ctx, sp, "main", "", maxLvl)
	}
	if err != nil {
		return nil, err
	}
	if expRes == nil || expRes.CommitCount == 0 || len(raw) == 0 {
		return &SpaceSyncExportPayload{Space: sp, MaxLevel: maxLvl}, nil
	}
	return &SpaceSyncExportPayload{
		Space:        sp,
		BaseCommit:   expRes.BaseCommit,
		HeadCommit:   expRes.HeadCommit,
		CommitCount:  expRes.CommitCount,
		MaxLevel:     maxLvl,
		DomainsByHDP: domains,
		PacketB64:   base64.StdEncoding.EncodeToString(raw),
	}, nil
}

// SpaceSyncImportInput bundles dependencies and parameters for ImportSpaceSyncPacket.
type SpaceSyncImportInput struct {
	Engine             *memengine.Service
	DB                 *store.DB
	Index              *memindex.Index
	Space              string
	RawCap             []byte
	Domains            map[string]string
	IncludeLockedVault bool
}

// ImportSpaceSyncPacket verifies, re-seals under local CLKA GGM keys, merges onto `main`,
// and immediately indexes newly imported unlocked notes into SQLite FTS5 + code anchors + epistemic metadata.
func ImportSpaceSyncPacket(ctx context.Context, in SpaceSyncImportInput) (*memengine.PacketImportResult, error) {
	if in.Engine == nil || in.DB == nil {
		return nil, errors.New("spacesync: memory engine unavailable")
	}
	sp := strings.TrimSpace(in.Space)
	if sp == "" || memengine.IsSystemShard(sp) {
		return nil, errors.New("spacesync: valid non-system space name required")
	}
	maxLvl := syncMaxLevel(in.IncludeLockedVault)
	res, err := in.Engine.ImportOwnerSyncPacketFiltered(ctx, in.RawCap, sp, in.Domains, maxLvl)
	if err != nil {
		return nil, err
	}
	if in.Index != nil && res != nil {
		owner := memengine.OwnerPrincipal()
		for _, seq := range res.ImportedSeqs {
			rec, gErr := in.DB.GetFragment(sp, seq)
			if gErr != nil || rec.Seq == 0 || rec.Forgotten || rec.Level >= memengine.LockedNoteLevel || rec.Class == materialize.DocSpineClass || rec.Class == "retraction" {
				continue
			}
			plain, ok := in.Engine.OpenFragmentPlaintext(ctx, rec, memengine.OpenPlaintextOpts{Principal: owner})
			if !ok || len(plain) == 0 {
				continue
			}
			body := string(plain)
			var provSrc string
			var mod *core.Modality
			if len(rec.Provenance) > 0 {
				if prov, pErr := core.ParseProvenance(rec.Provenance); pErr == nil {
					provSrc = strings.TrimSpace(prov.Source)
					mod = prov.Modality
				}
			}
			_ = in.Index.IndexFragment(ctx, sp, rec.Seq, rec.Level, rec.Path, body)
			in.Index.ClassifyAndRecordNoteBasis(ctx, memindex.EpistemicClassifyInput{
				Shard:     sp,
				Seq:       rec.Seq,
				RelPath:   rec.Path,
				Body:      body,
				ClientID:  provSrc,
				NoteClass: rec.Class,
				Modality:  mod,
				Tainted:   rec.Tainted,
			})
		}
	}
	return res, nil
}

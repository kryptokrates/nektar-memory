package spacesync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

var reShardClean = regexp.MustCompile(`[^a-z0-9_-]+`)

// SyncPublicResult reports how many Public-zone notes were synced into the Space's Law Book shard.
type SyncPublicResult struct {
	Space       string `json:"space"`
	Shard       string `json:"shard"`
	PublicCount int    `json:"publicCount"`
	Synced      int    `json:"synced"`
}

// PublicSyncHooks bridges file reading and Law Book uploads without adding layer dependencies.
type PublicSyncHooks struct {
	ReadPublicFile func(ctx context.Context, space, relPath string) (level int, text string, err error)
	PushPublicNote func(ctx context.Context, shard, space, relPath, text string, atoms []string) error
}

// SanitizeLawBookShard maps a Memory Space name into a valid Law Book shard slug.
func SanitizeLawBookShard(space string) string {
	low := strings.ToLower(strings.TrimSpace(space))
	low = strings.Trim(reShardClean.ReplaceAllString(low, "-"), "-_")
	if low == "" {
		return "personal"
	}
	if len(low) > 48 {
		low = low[:48]
	}
	return low
}

// SyncPublicNotes syncs ONLY Public-zone (level 0) files of space into its Law Book shard.
// Working Memory and Locked Vault files are strictly excluded and never read or transmitted.
func SyncPublicNotes(
	ctx context.Context,
	deps SpaceTreeDeps,
	hooks PublicSyncHooks,
	space string,
) (*SyncPublicResult, error) {
	sp := strings.TrimSpace(space)
	if sp == "" {
		return nil, errors.New("spacesync: space is required")
	}
	tree, err := BuildSpaceTree(ctx, deps, sp, "", 1)
	if err != nil {
		return nil, err
	}
	shard := SanitizeLawBookShard(sp)
	res := &SyncPublicResult{Space: sp, Shard: shard}

	var pubFiles []SpaceTreeFile
	for _, f := range tree.Files {
		if f.Level == 0 && f.LockedSeq == 0 {
			pubFiles = append(pubFiles, f)
		}
	}
	res.PublicCount = len(pubFiles)
	if len(pubFiles) == 0 {
		return res, nil
	}
	if hooks.ReadPublicFile == nil || hooks.PushPublicNote == nil {
		return nil, errors.New("spacesync: sync hooks unavailable")
	}
	for _, f := range pubFiles {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		lvl, text, rErr := hooks.ReadPublicFile(ctx, sp, f.Path)
		if rErr != nil || lvl != 0 {
			continue
		}
		sum := sha256.Sum256([]byte(text))
		atoms := []string{fmt.Sprintf("brain_note(%q, %q, 0)", f.Path, hex.EncodeToString(sum[:]))}
		if summary := compactPublicSummary(text); summary != "" {
			atoms = append(atoms, fmt.Sprintf("brain_note_summary(%q, %q)", f.Path, summary))
		}
		if pErr := hooks.PushPublicNote(ctx, shard, sp, f.Path, text, atoms); pErr != nil {
			return res, pErr
		}
		res.Synced++
	}
	return res, nil
}

func compactPublicSummary(raw string) string {
	collapsed := strings.Join(strings.Fields(raw), " ")
	runes := []rune(collapsed)
	if len(runes) > 200 {
		return string(runes[:200])
	}
	return collapsed
}

// Compile-time check helper exported for service wrappers.
func NewSpaceTreeDeps(eng *memengine.Service, db *store.DB, idx *memindex.Index) SpaceTreeDeps {
	return SpaceTreeDeps{Engine: eng, DB: db, Index: idx}
}

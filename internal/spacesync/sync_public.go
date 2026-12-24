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

// SyncPublicNotes syncs ONLY committed Public-zone (level 0) fragments of space into its Law Book shard,
// emitting real (space, seq, hdp) provenance atoms rather than virtual file paths or hardcoded seq=0.
// Working Memory and Locked Vault fragments are strictly excluded and never read or transmitted.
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
	if deps.DB == nil || deps.Engine == nil {
		return nil, errors.New("spacesync: fragment store unavailable")
	}
	frags, err := deps.DB.ListFragments(sp)
	if err != nil {
		return nil, err
	}
	sup := deps.Engine.CollectSupersededSeqs(sp)
	shard := SanitizeLawBookShard(sp)
	res := &SyncPublicResult{Space: sp, Shard: shard}

	var pubRecs []store.FragmentRecord
	for _, rec := range frags {
		if rec.Forgotten || rec.Level != 0 || !rec.Public || sup[rec.Seq] > 0 {
			continue
		}
		if deps.Index != nil && deps.Index.IsNotePaused(ctx, sp, rec.Seq) {
			continue
		}
		pubRecs = append(pubRecs, rec)
	}
	res.PublicCount = len(pubRecs)
	if len(pubRecs) == 0 {
		return res, nil
	}
	if hooks.PushPublicNote == nil {
		return nil, errors.New("spacesync: sync hooks unavailable")
	}
	for _, rec := range pubRecs {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		text, ok := deps.Engine.OpenLocalFragmentPreview(ctx, rec)
		if !ok {
			continue
		}
		hdp := strings.ToLower(strings.TrimSpace(rec.HDP))
		if hdp == "" {
			sum := sha256.Sum256([]byte(text))
			hdp = hex.EncodeToString(sum[:])
		}
		ref := fmt.Sprintf("%s#%d", sp, rec.Seq)
		atoms := []string{
			fmt.Sprintf("brain_note(%q, %q, %d)", ref, hdp, rec.Seq),
			fmt.Sprintf("law_source_fragment(%q, %d, %q)", sp, rec.Seq, hdp),
		}
		if summary := compactPublicSummary(text); summary != "" {
			atoms = append(atoms, fmt.Sprintf("brain_note_summary(%q, %q)", ref, summary))
		}
		if pErr := hooks.PushPublicNote(ctx, shard, sp, ref, text, atoms); pErr != nil {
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

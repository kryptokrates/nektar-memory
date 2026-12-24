package spacesync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/materialize"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

// PublicRecallSnippet is one deterministic Public-zone (Level == 0) Markdown match
// safe for external BRC-105 pay-per-answer Oracle responses.
type PublicRecallSnippet struct {
	Space         string `json:"space"`
	Seq           int64  `json:"seq"`
	Path          string `json:"path"`
	Text          string `json:"text"`
	ContentSHA256 string `json:"contentSha256"`
	CommitHash    string `json:"commitHash,omitempty"`
}

// RecallPublicOnly searches ONLY active, unpaused Public-zone (Level == 0, Public == true)
// fragments in space using an unprivileged Level-0 external principal. Working Memory (25)
// and Locked Vault (80) fragments are mathematically and structurally excluded.
func RecallPublicOnly(
	ctx context.Context,
	deps SpaceTreeDeps,
	space, query string,
	limit int,
) ([]PublicRecallSnippet, error) {
	sp := strings.TrimSpace(space)
	if sp == "" {
		return nil, errors.New("spacesync: space is required")
	}
	if deps.Engine == nil || deps.DB == nil {
		return nil, errors.New("spacesync: engine unavailable")
	}
	if deps.Index != nil && deps.Index.GetSpaceState(ctx, sp) != memindex.SpaceActive {
		return []PublicRecallSnippet{}, nil
	}
	if limit <= 0 {
		limit = 5
	}
	if limit > 20 {
		limit = 20
	}

	frags, err := deps.DB.ListFragments(sp)
	if err != nil {
		return nil, err
	}
	sup := deps.Engine.CollectSupersededSeqs(sp)
	var paused map[int64]bool
	if deps.Index != nil {
		paused = deps.Index.ListPausedSeqs(ctx, sp)
	}
	q := strings.TrimSpace(query)
	ftsRank := buildPublicFTSRanks(ctx, deps.Index, sp, q, limit*4)
	publicPrincipal := guard.Principal{Type: "ExternalBuyer", ID: "brc105-public", Level: 0}
	terms := tokenizePublicQuery(q)

	type scored struct {
		item  PublicRecallSnippet
		score float64
		seq   int64
	}
	var matches []scored
	for _, rec := range frags {
		if !isEligiblePublicFragment(rec, sup[rec.Seq], paused[rec.Seq]) {
			continue
		}
		plain, ok := deps.Engine.OpenFragmentPlaintext(ctx, rec, memengine.OpenPlaintextOpts{Principal: publicPrincipal})
		if !ok {
			continue
		}
		snip, sc, keep := buildScoredPublicSnippet(sp, rec, plain, terms, ftsRank[rec.Seq])
		if keep {
			matches = append(matches, scored{item: snip, score: sc, seq: rec.Seq})
		}
	}

	sort.SliceStable(matches, func(i, j int) bool {
		if matches[i].score != matches[j].score {
			return matches[i].score > matches[j].score
		}
		return matches[i].seq > matches[j].seq
	})
	if len(matches) > limit {
		matches = matches[:limit]
	}
	out := make([]PublicRecallSnippet, len(matches))
	for i, m := range matches {
		out[i] = m.item
	}
	return out, nil
}

func buildPublicFTSRanks(ctx context.Context, idx *memindex.Index, sp, q string, limit int) map[int64]float64 {
	ftsRank := make(map[int64]float64)
	if q == "" || idx == nil {
		return ftsRank
	}
	hits, err := idx.SearchHybridRRF(ctx, memindex.HybridQuery{Query: q, Shard: sp, Limit: limit})
	if err != nil {
		return ftsRank
	}
	for _, h := range hits {
		if h.Shard == sp {
			ftsRank[h.Seq] = h.Rank
		}
	}
	return ftsRank
}

func isEligiblePublicFragment(rec store.FragmentRecord, supBy int64, isPaused bool) bool {
	if rec.Forgotten || rec.Level != 0 || !rec.Public || supBy > 0 || isPaused {
		return false
	}
	return rec.Class != "retraction" && rec.Class != materialize.DocSpineClass &&
		core.NormalizeRecordClass(rec.RecordClass) != core.RecordClassTrace
}

func buildScoredPublicSnippet(sp string, rec store.FragmentRecord, plain []byte, terms []string, rrf float64) (PublicRecallSnippet, float64, bool) {
	text := strings.TrimSpace(string(plain))
	lowText := strings.ToLower(text)
	if text == "" || strings.Contains(lowText, "nektar_lock") || strings.Contains(lowText, "nektar:redacted") {
		return PublicRecallSnippet{}, 0, false
	}
	sc := scorePublicCandidate(rec.Path, text, terms, rrf)
	if len(terms) > 0 && sc <= 0 {
		return PublicRecallSnippet{}, 0, false
	}
	sum := sha256.Sum256([]byte(text))
	return PublicRecallSnippet{
		Space:         sp,
		Seq:           rec.Seq,
		Path:          rec.Path,
		Text:          truncateRunes(text, 1600),
		ContentSHA256: hex.EncodeToString(sum[:]),
		CommitHash:    rec.CommitHash,
	}, sc, true
}

func tokenizePublicQuery(q string) []string {
	var out []string
	for _, f := range strings.Fields(strings.ToLower(q)) {
		t := strings.Trim(f, ".,;:!?\"'()[]{}`")
		if len(t) >= 2 {
			out = append(out, t)
		}
	}
	return out
}

func scorePublicCandidate(path, text string, terms []string, rrf float64) float64 {
	if len(terms) == 0 {
		return 1.0 + rrf
	}
	low := strings.ToLower(path + "\n" + text)
	hits := 0
	for _, t := range terms {
		if strings.Contains(low, t) {
			hits++
		}
	}
	if hits == 0 && rrf <= 0 {
		return 0
	}
	return float64(hits) + rrf*10.0
}

func truncateRunes(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "â€¦"
}

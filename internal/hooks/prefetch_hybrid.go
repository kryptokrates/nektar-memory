package hooks

import (
	"context"
	"strings"

	policy "github.com/kryptokrates/nektar-core/guard"
	memory "github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

type hybridTreeIsolation struct {
	blobs   map[string]bool
	pathSHA map[string]bool
	anc     map[int64]bool
	hasTree bool
}

func (b *InProcessBackend) tryOpenHybridHit(
	ctx context.Context,
	db *store.DB,
	h memindex.SearchHit,
	iso hybridTreeIsolation,
	p policy.Principal,
) (memory.RecalledFragment, bool) {
	if b.Index.IsNotePaused(ctx, h.Shard, h.Seq) {
		return memory.RecalledFragment{}, false
	}
	rec, err := db.GetFragment(h.Shard, h.Seq)
	if err != nil || rec.Seq == 0 || rec.Forgotten || rec.Class == "retraction" || rec.Level >= memory.LockedNoteLevel {
		return memory.RecalledFragment{}, false
	}
	if iso.hasTree {
		inTree := (rec.BlobHash != "" && iso.blobs[rec.BlobHash]) ||
			(rec.Path != "" && rec.ContentSHA256 != "" && iso.pathSHA[rec.Path+"\x00"+strings.ToLower(rec.ContentSHA256)])
		if !inTree {
			return memory.RecalledFragment{}, false
		}
	}
	if supSeq, sErr := db.SupersededBy(rec.Shard, rec.Seq); sErr == nil && supSeq > 0 {
		if !iso.hasTree || len(iso.anc) == 0 || iso.anc[supSeq] {
			return memory.RecalledFragment{}, false
		}
	}
	plain, opened := b.Mem.OpenFragmentPlaintext(ctx, rec, memory.OpenPlaintextOpts{Principal: p})
	if !opened {
		return memory.RecalledFragment{}, false
	}
	return memory.RecalledFragment{
		Shard:     rec.Shard,
		Seq:       rec.Seq,
		Path:      rec.Path,
		Text:      string(plain),
		Level:     rec.Level,
		Class:     rec.Class,
		Public:    rec.Public,
		CreatedAt: rec.CreatedAt,
	}, true
}

func (b *InProcessBackend) recallSpaceHybridOnly(
	ctx context.Context,
	space string,
	req PrefetchRequest,
	p policy.Principal,
	limit int,
) []memory.RecalledFragment {
	if b.Index == nil || b.Mem.DB() == nil {
		return nil
	}
	hasSignal := strings.TrimSpace(req.Query) != "" || len(req.ActiveFiles) > 0 || strings.TrimSpace(req.CWD) != ""
	if !hasSignal {
		return nil
	}
	hits, err := b.Index.SearchHybridRRF(ctx, memindex.HybridQuery{
		Query:       req.Query,
		Shard:       space,
		ActiveFiles: req.ActiveFiles,
		CWD:         req.CWD,
		Limit:       limit * 3,
	})
	if err != nil || len(hits) == 0 {
		return nil
	}
	blobs, pathSHA, anc, hasTree, _ := b.Mem.ActiveBranchFilter(ctx, space, "main")
	iso := hybridTreeIsolation{blobs: blobs, pathSHA: pathSHA, anc: anc, hasTree: hasTree}
	db := b.Mem.DB()
	out := make([]memory.RecalledFragment, 0, limit)
	for _, h := range hits {
		if len(out) >= limit {
			break
		}
		if frag, ok := b.tryOpenHybridHit(ctx, db, h, iso, p); ok {
			out = append(out, frag)
		}
	}
	return out
}

func (b *InProcessBackend) recallSpaceHybridOrFallback(
	ctx context.Context,
	space string,
	req PrefetchRequest,
	p policy.Principal,
	limit int,
) []memory.RecalledFragment {
	if b == nil || b.Mem == nil || strings.TrimSpace(space) == "" {
		return nil
	}
	if fast := b.recallSpaceHybridOnly(ctx, space, req, p, limit); len(fast) > 0 {
		return fast
	}
	items, _ := b.Mem.Recall(ctx, memory.RecallInput{
		Memory:                   space,
		Query:                    req.Query,
		Principal:                p,
		AllowUnanchoredDraft:     true,
		DeterministicLexicalOnly: true,
		HidePaused:               true,
		Limit:                    limit,
	})
	return items
}

package fraglaw

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/epistemic"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-memory/internal/fragstore"
)

var reExploreLockToken = regexp.MustCompile(`\{\{NEKTAR_LOCK:([^:#}]+)#([0-9]+):([^:}]+):([^:}]+)(?::[^}]*)?\}\}`)

// FragmentExploreNode is one vertex inside the bidirectional Fragment Explorer DAG.
type FragmentExploreNode struct {
	Space          string `json:"space"`
	Seq            int64  `json:"seq"`
	HDP            string `json:"hdp,omitempty"`
	Leaf           string `json:"leaf,omitempty"`
	Zone           string `json:"zone"`
	Level          int    `json:"level"`
	Domain         string `json:"domain"`
	Epoch          uint64 `json:"epoch"`
	Class          string `json:"class,omitempty"`
	Stratum        string `json:"stratum,omitempty"`
	EpistemicBasis string `json:"epistemicBasis,omitempty"`
	IsHumanTruth   bool   `json:"isHumanTruth,omitempty"`
	Path           string `json:"path,omitempty"`
	CommitHash     string `json:"commitHash,omitempty"`
	TransitionHash string `json:"transitionHash,omitempty"`
	BatchN         int64  `json:"batchN"`
	AnchorTxID     string `json:"anchorTxid,omitempty"`
	Author         string `json:"author,omitempty"`
	AuthorLabel    string `json:"authorLabel,omitempty"`
	Version        int    `json:"version,omitempty"`
	HasHistory     bool   `json:"hasHistory,omitempty"`
	Text           string `json:"text,omitempty"`
	Snippet        string `json:"snippet,omitempty"`
	Relation       string `json:"relation,omitempty"`
	Reason         string `json:"reason,omitempty"`
	Depth          int    `json:"depth,omitempty"`
	FromSpace      string `json:"fromSpace,omitempty"`
	FromSeq        int64  `json:"fromSeq,omitempty"`
	Dangling       bool   `json:"dangling,omitempty"`
	Forgotten      bool   `json:"forgotten,omitempty"`
}

// FragmentExploreEdge represents one directed AORG / provenance edge between two fragments.
type FragmentExploreEdge struct {
	FromSpace  string `json:"fromSpace"`
	FromSeq    int64  `json:"fromSeq"`
	ToSpace    string `json:"toSpace"`
	ToSeq      int64  `json:"toSeq"`
	Kind       string `json:"kind"`
	TargetHDP  string `json:"targetHdp,omitempty"`
	TargetLeaf string `json:"targetLeaf,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Dangling   bool   `json:"dangling,omitempty"`
}

// FragmentExploreReceipt links a nektarr1.* receipt that cites the explored fragment.
type FragmentExploreReceipt struct {
	ReceiptHash string `json:"receiptHash"`
	Token       string `json:"token,omitempty"`
	CreatedAt   int64  `json:"createdAt"`
	Tier        string `json:"tier,omitempty"`
}

// FragmentExploreBacklink captures a textual/markdown/fragment_ref reference to the explored fragment.
type FragmentExploreBacklink struct {
	Space   string `json:"space"`
	Seq     int64  `json:"seq"`
	Kind    string `json:"kind"`
	Snippet string `json:"snippet,omitempty"`
}

func accessZoneSlug(level int) string {
	switch {
	case level >= memengine.LockedNoteLevel:
		return "vault"
	case level <= 0:
		return "public"
	default:
		return "context"
	}
}

func buildExploreNode(env Env, sp string, seq int64, includeFullText bool) FragmentExploreNode {
	node := FragmentExploreNode{
		Space:    sp,
		Seq:      seq,
		Zone:     "context",
		Domain:   "general",
		Epoch:    1,
		BatchN:   -1,
		Dangling: true,
	}
	if env.DB == nil {
		return node
	}
	rec, err := env.DB.GetFragment(sp, seq)
	if err != nil || rec.Seq == 0 {
		return node
	}
	ep := rec.LatticeEpoch
	if ep == 0 {
		ep = 1
	}
	node.HDP = rec.HDP
	node.Leaf = rec.Leaf
	node.Zone = accessZoneSlug(rec.Level)
	node.Level = rec.Level
	node.Domain = ExtractFragmentDomain(rec)
	node.Epoch = ep
	node.Class = rec.Class
	node.Path = rec.Path
	node.CommitHash = rec.CommitHash
	node.TransitionHash = rec.TransitionHash
	node.BatchN = rec.BatchN
	node.AnchorTxID = rec.AnchorTxID
	var writers map[int64]string
	var storedBasis string
	if env.Index != nil {
		writers = env.Index.NoteWriters(context.Background(), sp)
		storedBasis, _, _ = env.Index.GetNoteEpistemicBasis(context.Background(), sp, seq)
	}
	author := fragstore.ResolveFragmentAuthor(rec, writers)
	isAuth := fragstore.IsAuthorityFragment(context.Background(), env.DB, sp, seq)
	var mod *core.Modality
	if len(rec.Provenance) > 0 {
		if prov, pErr := core.ParseProvenance(rec.Provenance); pErr == nil {
			mod = prov.Modality
		}
	}
	st, basis := epistemic.Resolve(epistemic.Input{
		Modality:    mod,
		StoredBasis: storedBasis,
		Author:      author,
		NoteClass:   rec.Class,
		IsAuthority: isAuth,
		Tainted:     rec.Tainted,
	})
	node.Author = author
	node.AuthorLabel = fragstore.FormatAuthorLabel(author)
	node.Stratum = st
	node.EpistemicBasis = basis
	node.IsHumanTruth = st == epistemic.StratumPrimary
	ver := 1
	if list, lErr := env.DB.ListFragments(sp); lErr == nil {
		if d := fragstore.ResolveSpaceVersionDepths(list, sp)[seq]; d > ver {
			ver = d
		}
	}
	node.Version = ver
	node.HasHistory = ver > 1
	node.Dangling = false
	node.Forgotten = rec.Forgotten
	if rec.Level < memengine.LockedNoteLevel && !rec.Forgotten && len(rec.Data) > 0 {
		txt := strings.TrimSpace(string(rec.Data))
		if includeFullText {
			node.Text = txt
		}
		if len(txt) > 180 {
			node.Snippet = txt[:180] + "..."
		} else {
			node.Snippet = txt
		}
	}
	return node
}

func inverseRelationKind(kind string) string {
	switch kind {
	case string(core.RefinementSupersedes):
		return "superseded_by"
	case string(core.RefinementContradicts):
		return "contradicted_by"
	case string(core.RefinementQualifies):
		return "qualified_by"
	case string(core.RefinementCorroborates):
		return "corroborated_by"
	case string(core.RefinementDerivedFrom):
		return "derived_by"
	default:
		return "refined_by"
	}
}

type exploreBFSItem struct {
	space string
	seq   int64
	depth int
}

func collectOutgoingFragmentEdges(rec store.FragmentRecord, curSpace string, curSeq int64, depth int) []FragmentExploreEdge {
	var out []FragmentExploreEdge
	if rec.Supersedes > 0 {
		out = append(out, FragmentExploreEdge{
			FromSpace: curSpace, FromSeq: curSeq, ToSpace: curSpace, ToSeq: rec.Supersedes,
			Kind: string(core.RefinementSupersedes),
		})
	}
	if prov, pErr := core.ParseProvenance(rec.Provenance); pErr == nil {
		for _, re := range prov.Refines {
			if re.TargetSeq <= 0 {
				continue
			}
			ts := firstNonEmpty(re.TargetShard, curSpace)
			out = append(out, FragmentExploreEdge{
				FromSpace: curSpace, FromSeq: curSeq, ToSpace: ts, ToSeq: re.TargetSeq,
				Kind: firstNonEmpty(string(re.Kind), string(core.RefinementRefines)),
				TargetHDP: re.TargetHDP, TargetLeaf: re.TargetLeaf, Reason: re.Reason,
			})
		}
	}
	for _, idStr := range rec.DerivedFromIDs {
		if sp, sq, ok := parseExploreFragRef(curSpace, idStr); ok {
			out = append(out, FragmentExploreEdge{
				FromSpace: curSpace, FromSeq: curSeq, ToSpace: sp, ToSeq: sq,
				Kind: string(core.RefinementDerivedFrom),
			})
		}
	}
	if depth == 0 && rec.Level < memengine.LockedNoteLevel && len(rec.Data) > 0 {
		for _, m := range reExploreLockToken.FindAllStringSubmatch(string(rec.Data), -1) {
			if lSeq, pErr := strconv.ParseInt(m[2], 10, 64); pErr == nil && lSeq > 0 {
				out = append(out, FragmentExploreEdge{
					FromSpace: curSpace, FromSeq: curSeq, ToSpace: strings.TrimSpace(m[1]), ToSeq: lSeq,
					Kind: "inline_lock", Reason: "locked-vault-span",
				})
			}
		}
	}
	return out
}

func collectExploreAncestors(env Env, rep *FragmentLineageReport, addEdge func(FragmentExploreEdge)) {
	const maxNodes = 256
	seen := map[string]bool{fmt.Sprintf("%s#%d", rep.Space, rep.Seq): true}
	queue := []exploreBFSItem{{space: rep.Space, seq: rep.Seq, depth: 0}}
	for len(queue) > 0 && len(rep.Ancestors) < maxNodes {
		cur := queue[0]
		queue = queue[1:]
		rec, err := env.DB.GetFragment(cur.space, cur.seq)
		if err != nil || rec.Seq == 0 {
			continue
		}
		for _, e := range collectOutgoingFragmentEdges(rec, cur.space, cur.seq, cur.depth) {
			node := buildExploreNode(env, e.ToSpace, e.ToSeq, false)
			e.Dangling = node.Dangling
			addEdge(e)
			key := fmt.Sprintf("%s#%d", e.ToSpace, e.ToSeq)
			if seen[key] {
				continue
			}
			seen[key] = true
			node.Relation, node.Reason, node.Depth = e.Kind, e.Reason, cur.depth+1
			node.FromSpace, node.FromSeq = cur.space, cur.seq
			rep.Ancestors = append(rep.Ancestors, node)
			if !node.Dangling && !node.Forgotten {
				queue = append(queue, exploreBFSItem{space: e.ToSpace, seq: e.ToSeq, depth: cur.depth + 1})
			}
		}
	}
}

func collectExploreDescendants(ctx context.Context, env Env, rep *FragmentLineageReport, addEdge func(FragmentExploreEdge)) {
	const maxNodes = 256
	seen := map[string]bool{fmt.Sprintf("%s#%d", rep.Space, rep.Seq): true}
	queue := []exploreBFSItem{{space: rep.Space, seq: rep.Seq, depth: 0}}
	for len(queue) > 0 && len(rep.Descendants) < maxNodes {
		cur := queue[0]
		queue = queue[1:]
		for _, ch := range queryIncomingFragmentEdges(ctx, env.DB, cur.space, cur.seq) {
			addEdge(FragmentExploreEdge{
				FromSpace: ch.space, FromSeq: ch.seq, ToSpace: cur.space, ToSeq: cur.seq,
				Kind: ch.kind, Reason: ch.reason,
			})
			key := fmt.Sprintf("%s#%d", ch.space, ch.seq)
			if seen[key] {
				continue
			}
			seen[key] = true
			node := buildExploreNode(env, ch.space, ch.seq, false)
			node.Relation, node.Reason, node.Depth = inverseRelationKind(ch.kind), ch.reason, cur.depth+1
			node.FromSpace, node.FromSeq = cur.space, cur.seq
			rep.Descendants = append(rep.Descendants, node)
			if !node.Dangling && !node.Forgotten {
				queue = append(queue, exploreBFSItem{space: ch.space, seq: ch.seq, depth: cur.depth + 1})
			}
		}
	}
}

func populateFragmentExplorer(ctx context.Context, env Env, rep *FragmentLineageReport) {
	if env.DB == nil || rep == nil {
		return
	}
	rootNode := buildExploreNode(env, rep.Space, rep.Seq, true)
	rep.Root = &rootNode

	edgeSeen := make(map[string]bool)
	addEdge := func(e FragmentExploreEdge) {
		key := fmt.Sprintf("%s#%d->%s#%d:%s", e.FromSpace, e.FromSeq, e.ToSpace, e.ToSeq, e.Kind)
		if !edgeSeen[key] {
			edgeSeen[key] = true
			rep.Edges = append(rep.Edges, e)
		}
	}
	collectExploreAncestors(env, rep, addEdge)
	collectExploreDescendants(ctx, env, rep, addEdge)
	rep.Backlinks = queryFragmentBacklinks(ctx, env.DB, rep.Space, rep.Seq)
	rep.Receipts = queryFragmentReceipts(env.DB, rep.Space, rep.Seq)
}

type incomingEdgeRow struct {
	space  string
	seq    int64
	kind   string
	reason string
}

func queryIncomingFragmentEdges(ctx context.Context, db *store.DB, targetSpace string, targetSeq int64) []incomingEdgeRow {
	var out []incomingEdgeRow
	seen := make(map[string]bool)
	add := func(sp string, sq int64, kind, reason string) {
		k := fmt.Sprintf("%s#%d:%s", sp, sq, kind)
		if sq <= 0 || seen[k] {
			return
		}
		seen[k] = true
		out = append(out, incomingEdgeRow{space: sp, seq: sq, kind: kind, reason: reason})
	}
	if db == nil {
		return out
	}
	targetHDP := ""
	if rec, err := db.GetFragment(targetSpace, targetSeq); err == nil {
		targetHDP = rec.HDP
	}
	if aorg, err := db.ListAORGChildrenOpts(targetSpace, targetSeq, targetHDP, true); err == nil {
		for _, ch := range aorg {
			add(ch.FromShard, ch.FromSeq, firstNonEmpty(ch.Kind, string(core.RefinementRefines)), ch.Reason)
		}
	}
	rdb, unlock := db.ReadConn()
	defer unlock()
	rows, err := rdb.QueryContext(ctx, `SELECT shard, seq FROM fragments WHERE shard = ? AND supersedes = ? ORDER BY seq ASC`, targetSpace, targetSeq)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var sp string
			var sq int64
			if rows.Scan(&sp, &sq) == nil {
				add(sp, sq, string(core.RefinementSupersedes), "")
			}
		}
	}
	return out
}

func queryFragmentBacklinks(ctx context.Context, db *store.DB, targetSpace string, targetSeq int64) []FragmentExploreBacklink {
	if db == nil {
		return nil
	}
	seqStr := strconv.FormatInt(targetSeq, 10)
	fragKey := "frag:" + targetSpace + "#" + seqStr
	legacyKey := "seq:" + seqStr
	rdb, unlock := db.ReadConn()
	defer unlock()
	rows, err := rdb.QueryContext(ctx,
		`SELECT shard, src_seq, edge_kind FROM memory_edges
		  WHERE dst_target = ? OR (shard = ? AND dst_target = ?)
		  ORDER BY shard ASC, src_seq ASC LIMIT 128`,
		fragKey, targetSpace, legacyKey,
	)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []FragmentExploreBacklink
	for rows.Next() {
		var bl FragmentExploreBacklink
		if rows.Scan(&bl.Space, &bl.Seq, &bl.Kind) == nil && bl.Seq > 0 {
			if rec, gErr := db.GetFragment(bl.Space, bl.Seq); gErr == nil && rec.Level < memengine.LockedNoteLevel && !rec.Forgotten {
				s := strings.TrimSpace(string(rec.Data))
				if len(s) > 140 {
					s = s[:140] + "..."
				}
				bl.Snippet = s
			}
			out = append(out, bl)
		}
	}
	return out
}

func queryFragmentReceipts(db *store.DB, targetSpace string, targetSeq int64) []FragmentExploreReceipt {
	if db == nil {
		return nil
	}
	frags, err := db.ListFragments(memengine.ReceiptsShard)
	if err != nil || len(frags) == 0 {
		return nil
	}
	var out []FragmentExploreReceipt
	for _, f := range frags {
		if len(f.Data) == 0 {
			continue
		}
		var doc struct {
			ReceiptHash  string `json:"receiptHash"`
			Token        string `json:"token"`
			GroundingTier string `json:"groundingTier"`
			FragmentRefs []struct {
				Shard string `json:"shard"`
				Seq   int64  `json:"seq"`
			} `json:"fragmentRefs"`
		}
		if json.Unmarshal(f.Data, &doc) != nil {
			continue
		}
		matched := false
		for _, ref := range doc.FragmentRefs {
			if ref.Shard == targetSpace && ref.Seq == targetSeq {
				matched = true
				break
			}
		}
		if matched {
			out = append(out, FragmentExploreReceipt{
				ReceiptHash: firstNonEmpty(doc.ReceiptHash, f.HDP),
				Token:       doc.Token,
				CreatedAt:   f.CreatedAt,
				Tier:        doc.GroundingTier,
			})
		}
	}
	return out
}

func parseExploreFragRef(defaultSpace, raw string) (string, int64, bool) {
	s := strings.TrimSpace(raw)
	sp, sqStr, ok := strings.Cut(s, "#")
	if !ok {
		sp = defaultSpace
		sqStr = s
	}
	seq, err := strconv.ParseInt(strings.TrimSpace(sqStr), 10, 64)
	if err != nil || seq <= 0 {
		return "", 0, false
	}
	return firstNonEmpty(strings.TrimSpace(sp), defaultSpace), seq, true
}

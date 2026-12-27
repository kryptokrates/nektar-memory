package sweeps

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

const (
	DefaultPageBytes = 32 * 1024
	MaxPageBytes     = 128 * 1024
	DefaultPageLimit = 10
	MaxPageLimit     = 50
)

// ExhaustiveFragmentRef is a compact, non-truncated inventory handle for one active fragment.
type ExhaustiveFragmentRef struct {
	Space   string `json:"space"`
	Seq     int64  `json:"seq"`
	Path    string `json:"path,omitempty"`
	Title   string `json:"title,omitempty"`
	HDP     string `json:"hdp"`
	Stratum string `json:"stratum"`
}

// SweepPageSummary describes snapshot completeness, cursor progress, and any unmatched lexical inventory.
type SweepPageSummary struct {
	Mode            string                  `json:"mode"`
	Stratum         string                  `json:"stratum"`
	SetDigest       string                  `json:"setDigest"`
	Partition       string                  `json:"partition,omitempty"`
	MaxSeq          int64                   `json:"maxSeq"`
	TotalActive     int                     `json:"totalActive"`
	PartitionTotal  int                     `json:"partitionTotal"`
	MatchedTotal    int                     `json:"matchedTotal,omitempty"`
	UnmatchedTotal  int                     `json:"unmatchedTotal,omitempty"`
	UnmatchedRefs   []ExhaustiveFragmentRef `json:"unmatchedRefs,omitempty"`
	ReturnedInPage  int                     `json:"returnedInPage"`
	EnumeratedSoFar int                     `json:"enumeratedSoFar"`
	Remaining       int                     `json:"remaining"`
	NextCursor      string                  `json:"nextCursor,omitempty"`
	Complete        bool                    `json:"complete"`
	SnapshotChanged bool                    `json:"snapshotChanged,omitempty"`
	AddedSinceSnap  int                     `json:"addedSinceSnapshot,omitempty"`
}

// SweepScopeInput specifies universal-quantification (`∀x ∈ S`) completeness verification in `groundedAnswer`.
type SweepScopeInput struct {
	Space     string `json:"space"`
	Domain    string `json:"domain,omitempty"`
	Branch    string `json:"branch,omitempty"`
	AtCommit  string `json:"atCommit,omitempty"`
	Stratum   string `json:"stratum,omitempty"`
	SetDigest string `json:"setDigest,omitempty"`
}

// SweepCoverageCheckResult reports whether 100% of the active set was traversed via exhaustive recall.
type SweepCoverageCheckResult struct {
	OK             bool                          `json:"ok"`
	Proof          *receipt.SweepCoverageProof   `json:"proof"`
	UnreadRefs     []ExhaustiveFragmentRef       `json:"unreadRefs,omitempty"`
	ActiveStratums map[receipt.FragmentRef]string `json:"-"`
}

// Entry pairs a decrypted recalled fragment with its store record, resolved stratum, and display title.
type Entry struct {
	Frag    memengine.RecalledFragment
	Rec     store.FragmentRecord
	Stratum string
	Title   string
}

// ParsedCursor represents a decoded v1 exhaustive sweep pagination cursor.
type ParsedCursor struct {
	Valid      bool
	SetDigest  string
	MaxSeq     int64
	Partition  string
	AfterSpace string
	AfterSeq   int64
	PrevRead   int
}

// ParsePartitionSpec parses an optional deterministic `"k/K"` subagent partition spec.
func ParsePartitionSpec(raw string) (idx, total int, canon string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 1, 1, "", nil
	}
	lhs, rhs, ok := strings.Cut(s, "/")
	if !ok {
		return 0, 0, "", fmt.Errorf("recall: invalid partition %q (expected k/K, e.g. 1/4)", raw)
	}
	k, err1 := strconv.Atoi(strings.TrimSpace(lhs))
	n, err2 := strconv.Atoi(strings.TrimSpace(rhs))
	if err1 != nil || err2 != nil || k < 1 || n < 1 || k > n || n > 256 {
		return 0, 0, "", fmt.Errorf("recall: invalid partition %q (require 1 <= k <= K <= 256)", raw)
	}
	return k, n, fmt.Sprintf("%d/%d", k, n), nil
}

// ParseCursor validates an opaque snapshot-pinned v1 sweep cursor.
func ParseCursor(raw string) (ParsedCursor, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ParsedCursor{}, nil
	}
	parts := strings.Split(s, "|")
	if len(parts) != 7 || parts[0] != "v1" {
		return ParsedCursor{}, errors.New("recall: malformed exhaustive cursor")
	}
	maxSeq, err1 := strconv.ParseInt(parts[2], 10, 64)
	afterSeq, err2 := strconv.ParseInt(parts[5], 10, 64)
	prevRead, err3 := strconv.Atoi(parts[6])
	if err1 != nil || err2 != nil || err3 != nil || parts[1] == "" {
		return ParsedCursor{}, errors.New("recall: malformed exhaustive cursor bounds")
	}
	return ParsedCursor{
		Valid:      true,
		SetDigest:  parts[1],
		MaxSeq:     maxSeq,
		Partition:  parts[3],
		AfterSpace: parts[4],
		AfterSeq:   afterSeq,
		PrevRead:   prevRead,
	}, nil
}

// EncodeCursor serializes a v1 sweep pagination cursor.
func EncodeCursor(digest string, maxSeq int64, part, lastSpace string, lastSeq int64, enumSoFar int) string {
	return fmt.Sprintf("v1|%s|%d|%s|%s|%d|%d", digest, maxSeq, part, lastSpace, lastSeq, enumSoFar)
}

// ExtractFirstHeadingOrLine extracts a concise non-empty title from a fragment body or path.
func ExtractFirstHeadingOrLine(text, path string, seq int64) string {
	for line := range strings.SplitSeq(text, "\n") {
		t := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line), "#-*>` "))
		if t != "" {
			if len(t) > 96 {
				return t[:96] + "..."
			}
			return t
		}
	}
	if p := strings.TrimSpace(path); p != "" {
		return p
	}
	return fmt.Sprintf("Fragment #%d", seq)
}

// ComputeActiveSetDigest computes the canonical SHA-256 commitment over sorted `(space#seq:hdp)` active entries.
func ComputeActiveSetDigest(entries []Entry) (string, int64) {
	h := sha256.New()
	_, _ = h.Write([]byte("nektar:active-set:v1\n"))
	var maxSeq int64
	for _, e := range entries {
		if e.Frag.Seq > maxSeq {
			maxSeq = e.Frag.Seq
		}
		_, _ = fmt.Fprintf(h, "%s#%d:%s\n", e.Frag.Shard, e.Frag.Seq, strings.ToLower(strings.TrimSpace(e.Frag.HDP)))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), maxSeq
}

// MatchesAllLexicalTerms checks whether path+text matches all whitespace-separated query tokens.
func MatchesAllLexicalTerms(entry Entry, rawQuery string) bool {
	q := strings.ToLower(strings.TrimSpace(rawQuery))
	if q == "" {
		return true
	}
	hay := strings.ToLower(entry.Frag.Path + "\n" + entry.Frag.Text)
	if strings.Contains(hay, q) {
		return true
	}
	terms := strings.Fields(q)
	for _, term := range terms {
		if !strings.Contains(hay, term) {
			return false
		}
	}
	return len(terms) > 0
}

// PartitionAndFilter slices entries into partition `partIdx/partTotal` and splits lexical matches vs unmatched inventory refs.
func PartitionAndFilter(allEntries []Entry, partIdx, partTotal int, query string) (partEntries, candidates []Entry, unmatched []ExhaustiveFragmentRef) {
	partEntries = allEntries
	if partTotal > 1 && len(allEntries) > 0 {
		start := (partIdx - 1) * len(allEntries) / partTotal
		end := partIdx * len(allEntries) / partTotal
		partEntries = allEntries[start:end]
	}
	hasQuery := strings.TrimSpace(query) != ""
	for _, e := range partEntries {
		if !hasQuery || MatchesAllLexicalTerms(e, query) {
			candidates = append(candidates, e)
			continue
		}
		unmatched = append(unmatched, ExhaustiveFragmentRef{
			Space: e.Frag.Shard, Seq: e.Frag.Seq, Path: e.Frag.Path,
			Title: e.Title, HDP: e.Frag.HDP, Stratum: e.Stratum,
		})
	}
	return partEntries, candidates, unmatched
}

// PaginateCandidates selects the next byte- and count-bounded page after `cur`.
func PaginateCandidates(candidates []Entry, cur ParsedCursor, rawLimit, rawBytes int) (pageFrags []memengine.RecalledFragment, startIdx, endIdx int) {
	if cur.Valid {
		for startIdx < len(candidates) {
			c := candidates[startIdx].Frag
			if c.Shard > cur.AfterSpace || (c.Shard == cur.AfterSpace && c.Seq > cur.AfterSeq) {
				break
			}
			startIdx++
		}
	}
	pageLimit := clampBound(rawLimit, DefaultPageLimit, MaxPageLimit)
	pageBytes := clampBound(rawBytes, DefaultPageBytes, MaxPageBytes)
	usedBytes := 0
	endIdx = startIdx
	for endIdx < len(candidates) && len(pageFrags) < pageLimit {
		f := candidates[endIdx].Frag
		itemBytes := len(f.Text) + len(f.Path) + 64
		if len(pageFrags) > 0 && usedBytes+itemBytes > pageBytes {
			break
		}
		pageFrags = append(pageFrags, f)
		usedBytes += itemBytes
		endIdx++
	}
	return pageFrags, startIdx, endIdx
}

func clampBound(v, def, hi int) int {
	if v <= 0 {
		return def
	}
	if v > hi {
		return hi
	}
	return v
}

// RecordPageReads records HDP-bound exhaustive read witnesses in memindex.
func RecordPageReads(ctx context.Context, idx *memindex.Index, clientID, setDigest string, pageFrags []memengine.RecalledFragment) {
	if idx == nil || len(pageFrags) == 0 {
		return
	}
	cl := strings.TrimSpace(clientID)
	if cl == "" {
		cl = "mcp"
	}
	logs := make([]memindex.AccessLogRecord, 0, len(pageFrags))
	for _, f := range pageFrags {
		logs = append(logs, memindex.AccessLogRecord{
			Shard:   f.Shard,
			Seq:     f.Seq,
			Receipt: setDigest + "|hdp=" + strings.ToLower(strings.TrimSpace(f.HDP)),
		})
	}
	_ = idx.RecordExhaustiveSweepBatch(ctx, cl, logs)
}

// CheckCoverageInput groups arguments for CheckReadCoverage.
type CheckCoverageInput struct {
	Index       *memindex.Index
	Scope       SweepScopeInput
	WantStratum string
	SetDigest   string
	MaxSeq      int64
	Entries     []Entry
}

// CheckReadCoverage verifies 100% HDP read-witness coverage across active `Entries` and constructs SweepCoverageProof.
func CheckReadCoverage(ctx context.Context, in CheckCoverageInput) *SweepCoverageCheckResult {
	readBySpace := make(map[string]map[int64]map[string]bool)
	var unread []ExhaustiveFragmentRef
	stratums := make(map[receipt.FragmentRef]string, len(in.Entries))
	verifiedRead := 0

	for _, e := range in.Entries {
		stratums[receipt.FragmentRef{Shard: e.Frag.Shard, Seq: e.Frag.Seq}] = e.Stratum
		rm, loaded := readBySpace[e.Frag.Shard]
		if !loaded {
			if in.Index != nil {
				rm = in.Index.LoadExhaustiveReadHDPs(ctx, e.Frag.Shard)
			}
			readBySpace[e.Frag.Shard] = rm
		}
		hdpLow := strings.ToLower(strings.TrimSpace(e.Frag.HDP))
		if rm != nil && rm[e.Frag.Seq][hdpLow] {
			verifiedRead++
		} else {
			unread = append(unread, ExhaustiveFragmentRef{
				Space: e.Frag.Shard, Seq: e.Frag.Seq, Path: e.Frag.Path,
				Title: e.Title, HDP: e.Frag.HDP, Stratum: e.Stratum,
			})
		}
	}

	br := strings.TrimSpace(in.Scope.Branch)
	if br == "" {
		br = "main"
	}
	complete := len(in.Entries) > 0 && len(unread) == 0
	return &SweepCoverageCheckResult{
		OK: complete,
		Proof: &receipt.SweepCoverageProof{
			Space:        strings.TrimSpace(in.Scope.Space),
			Domain:       strings.TrimSpace(in.Scope.Domain),
			Branch:       br,
			Stratum:      in.WantStratum,
			SetDigest:    in.SetDigest,
			MaxSeq:       in.MaxSeq,
			TotalActive:  len(in.Entries),
			VerifiedRead: verifiedRead,
			Complete:     complete,
		},
		UnreadRefs:     unread,
		ActiveStratums: stratums,
	}
}

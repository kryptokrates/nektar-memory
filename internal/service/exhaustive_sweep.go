package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

const (
	defaultExhaustivePageBytes = 32 * 1024
	maxExhaustivePageBytes     = 128 * 1024
	defaultExhaustivePageLimit = 10
	maxExhaustivePageLimit     = 50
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

// ExhaustiveRecallResult is returned by RecallExhaustive (`recall` with `mode="exhaustive"`).
type ExhaustiveRecallResult struct {
	Count int              `json:"count"`
	Notes []RecallItemMeta `json:"notes"`
	Sweep SweepPageSummary `json:"sweep"`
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

type exhaustiveEntry struct {
	frag    memengine.RecalledFragment
	rec     store.FragmentRecord
	stratum string
	title   string
}

type parsedExhaustiveCursor struct {
	valid      bool
	setDigest  string
	maxSeq     int64
	partition  string
	afterSpace string
	afterSeq   int64
	prevRead   int
}

func parsePartitionSpec(raw string) (idx, total int, canon string, err error) {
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

func parseSweepCursor(raw string) (parsedExhaustiveCursor, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return parsedExhaustiveCursor{}, nil
	}
	parts := strings.Split(s, "|")
	if len(parts) != 7 || parts[0] != "v1" {
		return parsedExhaustiveCursor{}, errors.New("recall: malformed exhaustive cursor")
	}
	maxSeq, err1 := strconv.ParseInt(parts[2], 10, 64)
	afterSeq, err2 := strconv.ParseInt(parts[5], 10, 64)
	prevRead, err3 := strconv.Atoi(parts[6])
	if err1 != nil || err2 != nil || err3 != nil || parts[1] == "" {
		return parsedExhaustiveCursor{}, errors.New("recall: malformed exhaustive cursor bounds")
	}
	return parsedExhaustiveCursor{
		valid:      true,
		setDigest:  parts[1],
		maxSeq:     maxSeq,
		partition:  parts[3],
		afterSpace: parts[4],
		afterSeq:   afterSeq,
		prevRead:   prevRead,
	}, nil
}

func encodeSweepCursor(digest string, maxSeq int64, part, lastSpace string, lastSeq int64, enumSoFar int) string {
	return fmt.Sprintf("v1|%s|%d|%s|%s|%d|%d", digest, maxSeq, part, lastSpace, lastSeq, enumSoFar)
}

func extractFirstHeadingOrLine(text, path string, seq int64) string {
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

func computeCanonicalActiveSetDigest(entries []exhaustiveEntry) (string, int64) {
	h := sha256.New()
	_, _ = h.Write([]byte("nektar:active-set:v1\n"))
	var maxSeq int64
	for _, e := range entries {
		if e.frag.Seq > maxSeq {
			maxSeq = e.frag.Seq
		}
		_, _ = fmt.Fprintf(h, "%s#%d:%s\n", e.frag.Shard, e.frag.Seq, strings.ToLower(strings.TrimSpace(e.frag.HDP)))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), maxSeq
}

func matchesAllLexicalTerms(entry exhaustiveEntry, rawQuery string) bool {
	q := strings.ToLower(strings.TrimSpace(rawQuery))
	if q == "" {
		return true
	}
	hay := strings.ToLower(entry.frag.Path + "\n" + entry.frag.Text)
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

func isActiveBranchCandidate(rec store.FragmentRecord, bf branchMainFilter, opts RecallOptions) bool {
	if rec.Seq <= 0 || rec.Forgotten || (!opts.IncludeLocked && !opts.OwnerView && rec.Level >= memengine.LockedNoteLevel) {
		return false
	}
	if opts.AnchoredOnly && rec.BatchN < 0 {
		return false
	}
	if supSeq := bf.superseded[rec.Seq]; supSeq > 0 {
		if !bf.hasTree || len(bf.ancestrySeqs) == 0 || bf.ancestrySeqs[supSeq] {
			return false
		}
	}
	if bf.hasTree && len(bf.ancestrySeqs) > 0 && !bf.ancestrySeqs[rec.Seq] {
		return false
	}
	return checkFragmentDomainAndTime(rec, opts, nil)
}

func buildRecalledFromRecord(sh string, rec store.FragmentRecord, plain []byte) memengine.RecalledFragment {
	var refines []core.RefinementEdge
	if len(rec.Provenance) > 0 {
		if prov, pErr := core.ParseProvenance(rec.Provenance); pErr == nil {
			refines = prov.Refines
		}
	}
	return memengine.RecalledFragment{
		Shard: sh, Seq: rec.Seq, Path: rec.Path, CommitHash: rec.CommitHash,
		Text: string(plain), HDP: rec.HDP, Leaf: rec.Leaf, Level: rec.Level,
		Class: rec.Class, Public: rec.Public, LatticeEpoch: rec.LatticeEpoch,
		Refines: refines, AnchorTxID: rec.AnchorTxID, Tainted: rec.Tainted, CreatedAt: rec.CreatedAt,
	}
}

type spaceSweepAccumulator struct {
	branchNorm   string
	wantStratum  string
	opts         RecallOptions
	principal    guard.Principal
	pinnedMaxSeq int64
	rawFrags     []memengine.RecalledFragment
	recByKey     map[string]store.FragmentRecord
	stratumByKey map[string]string
	addedAfter   int
}

func (a *App) collectOneSpaceActiveEntries(ctx context.Context, sh string, acc *spaceSweepAccumulator) {
	list, err := a.DB.ListFragments(sh)
	if err != nil || len(list) == 0 {
		return
	}
	blobs, pathSHA, anc, hasTree, _ := a.Engine.ActiveBranchFilter(ctx, sh, acc.branchNorm)
	supMap := a.Engine.CollectSupersededSeqs(sh)
	bf := branchMainFilter{blobs: blobs, pathSHA: pathSHA, ancestrySeqs: anc, superseded: supMap, hasTree: hasTree}
	epiMap := a.Index.LoadSpaceEpistemicMap(ctx, sh)
	writers := a.Index.NoteWriters(ctx, sh)

	for _, rec := range list {
		if !isActiveBranchCandidate(rec, bf, acc.opts) {
			continue
		}
		if !acc.opts.OwnerView && a.Index.IsNotePaused(ctx, sh, rec.Seq) {
			continue
		}
		st, _, _ := a.ResolveFragmentStratumAndBasis(ctx, rec, epiMap, writers)
		if acc.wantStratum != memindex.StratumAll && st != acc.wantStratum {
			continue
		}
		if acc.pinnedMaxSeq > 0 && rec.Seq > acc.pinnedMaxSeq {
			acc.addedAfter++
			continue
		}
		plain, opened := a.Engine.OpenFragmentPlaintext(ctx, rec, memengine.OpenPlaintextOpts{Principal: acc.principal})
		if !opened {
			continue
		}
		k := fmt.Sprintf("%s#%d", sh, rec.Seq)
		acc.rawFrags = append(acc.rawFrags, buildRecalledFromRecord(sh, rec, plain))
		acc.recByKey[k] = rec
		acc.stratumByKey[k] = st
	}
}

func (a *App) collectCanonicalActiveEntries(
	ctx context.Context,
	opts RecallOptions,
	pinnedMaxSeq int64,
) ([]exhaustiveEntry, int, error) {
	wantStratum, err := memindex.NormalizeStratum(opts.Stratum)
	if err != nil {
		return nil, 0, fmt.Errorf("recall: invalid stratum %q (want all|primary|verified|agent)", opts.Stratum)
	}
	spaces, err := a.resolveCandidateRecallSpaces(ctx, opts, nil)
	if err != nil || len(spaces) == 0 {
		return nil, 0, err
	}
	sort.Strings(spaces)
	principal := guard.Principal{Type: "Agent", ID: "local-client", Level: memengine.DefaultPrivateNoteLevel}
	if opts.OwnerView || opts.IncludeLocked {
		principal = memengine.OwnerPrincipal()
	}
	acc := &spaceSweepAccumulator{
		branchNorm:   firstNonEmptyStr(opts.Branch, "main"),
		wantStratum:  wantStratum,
		opts:         opts,
		principal:    principal,
		pinnedMaxSeq: pinnedMaxSeq,
		recByKey:     make(map[string]store.FragmentRecord),
		stratumByKey: make(map[string]string),
	}
	for _, sh := range spaces {
		a.collectOneSpaceActiveEntries(ctx, sh, acc)
	}

	gated, gErr := a.applyReadPolicyGate(ctx, opts, acc.rawFrags)
	if gErr != nil {
		return nil, 0, gErr
	}
	fresh := a.applyRecallFreshnessPolicyTraced(ctx, opts, gated, nil)
	sort.Slice(fresh, func(i, j int) bool {
		if fresh[i].Shard != fresh[j].Shard {
			return fresh[i].Shard < fresh[j].Shard
		}
		return fresh[i].Seq < fresh[j].Seq
	})

	entries := make([]exhaustiveEntry, 0, len(fresh))
	for _, f := range fresh {
		k := fmt.Sprintf("%s#%d", f.Shard, f.Seq)
		entries = append(entries, exhaustiveEntry{
			frag:    f,
			rec:     acc.recByKey[k],
			stratum: acc.stratumByKey[k],
			title:   extractFirstHeadingOrLine(f.Text, f.Path, f.Seq),
		})
	}
	return entries, acc.addedAfter, nil
}

func partitionAndFilterSweepEntries(allEntries []exhaustiveEntry, partIdx, partTotal int, query string) (partEntries, candidates []exhaustiveEntry, unmatched []ExhaustiveFragmentRef) {
	partEntries = allEntries
	if partTotal > 1 && len(allEntries) > 0 {
		start := (partIdx - 1) * len(allEntries) / partTotal
		end := partIdx * len(allEntries) / partTotal
		partEntries = allEntries[start:end]
	}
	hasQuery := strings.TrimSpace(query) != ""
	for _, e := range partEntries {
		if !hasQuery || matchesAllLexicalTerms(e, query) {
			candidates = append(candidates, e)
			continue
		}
		unmatched = append(unmatched, ExhaustiveFragmentRef{
			Space: e.frag.Shard, Seq: e.frag.Seq, Path: e.frag.Path,
			Title: e.title, HDP: e.frag.HDP, Stratum: e.stratum,
		})
	}
	return partEntries, candidates, unmatched
}

func paginateSweepCandidates(candidates []exhaustiveEntry, cur parsedExhaustiveCursor, rawLimit, rawBytes int) (pageFrags []memengine.RecalledFragment, startIdx, endIdx int) {
	if cur.valid {
		for startIdx < len(candidates) {
			c := candidates[startIdx].frag
			if c.Shard > cur.afterSpace || (c.Shard == cur.afterSpace && c.Seq > cur.afterSeq) {
				break
			}
			startIdx++
		}
	}
	pageLimit := clampSweepBound(rawLimit, defaultExhaustivePageLimit, maxExhaustivePageLimit)
	pageBytes := clampSweepBound(rawBytes, defaultExhaustivePageBytes, maxExhaustivePageBytes)
	usedBytes := 0
	endIdx = startIdx
	for endIdx < len(candidates) && len(pageFrags) < pageLimit {
		f := candidates[endIdx].frag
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

func clampSweepBound(v, def, hi int) int {
	if v <= 0 {
		return def
	}
	if v > hi {
		return hi
	}
	return v
}

func (a *App) recordSweepPageReads(ctx context.Context, clientID, setDigest string, pageFrags []memengine.RecalledFragment) {
	if a.Index == nil || len(pageFrags) == 0 {
		return
	}
	logs := make([]memindex.AccessLogRecord, 0, len(pageFrags))
	for _, f := range pageFrags {
		logs = append(logs, memindex.AccessLogRecord{
			Shard:   f.Shard,
			Seq:     f.Seq,
			Receipt: setDigest + "|hdp=" + strings.ToLower(strings.TrimSpace(f.HDP)),
		})
	}
	_ = a.Index.RecordExhaustiveSweepBatch(ctx, firstNonEmptyStr(clientID, "mcp"), logs)
}

// RecallExhaustive performs deterministic, snapshot-pinned enumeration across 100% of active fragments
// matching (Space, Domain, Branch, Stratum) with byte-budgeted cursor paging and zero silent Top-K omission.
func (a *App) RecallExhaustive(ctx context.Context, opts RecallOptions) (*ExhaustiveRecallResult, error) {
	cur, err := parseSweepCursor(opts.Cursor)
	if err != nil {
		return nil, err
	}
	partIdx, partTotal, partCanon, err := parsePartitionSpec(firstNonEmptyStr(opts.Partition, cur.partition))
	if err != nil {
		return nil, err
	}
	wantStratum, err := memindex.NormalizeStratum(opts.Stratum)
	if err != nil {
		return nil, fmt.Errorf("recall: invalid stratum %q (want all|primary|verified|agent)", opts.Stratum)
	}

	allEntries, addedSince, err := a.collectCanonicalActiveEntries(ctx, opts, cur.maxSeq)
	if err != nil {
		return nil, err
	}
	setDigest, maxSeq := computeCanonicalActiveSetDigest(allEntries)
	if cur.valid && cur.maxSeq > 0 {
		maxSeq = cur.maxSeq
	}
	partEntries, candidates, unmatched := partitionAndFilterSweepEntries(allEntries, partIdx, partTotal, opts.Query)
	pageFrags, startIdx, endIdx := paginateSweepCandidates(candidates, cur, opts.Limit, opts.PageBytes)
	a.recordSweepPageReads(ctx, opts.ClientID, setDigest, pageFrags)

	notes := a.EnrichRecallItemsWithOptions(ctx, pageFrags, opts.IncludeAnnotations)
	remaining := len(candidates) - endIdx
	enumSoFar := startIdx + len(pageFrags)
	nextCursor := ""
	if remaining > 0 && len(pageFrags) > 0 {
		last := pageFrags[len(pageFrags)-1]
		pinnedDigest := setDigest
		if cur.valid && cur.setDigest != "" {
			pinnedDigest = cur.setDigest
		}
		nextCursor = encodeSweepCursor(pinnedDigest, maxSeq, partCanon, last.Shard, last.Seq, enumSoFar)
	}

	summary := SweepPageSummary{
		Mode:            "exhaustive",
		Stratum:         wantStratum,
		SetDigest:       setDigest,
		Partition:       partCanon,
		MaxSeq:          maxSeq,
		TotalActive:     len(allEntries),
		PartitionTotal:  len(partEntries),
		ReturnedInPage:  len(notes),
		EnumeratedSoFar: enumSoFar,
		Remaining:       remaining,
		NextCursor:      nextCursor,
		Complete:        remaining == 0,
		SnapshotChanged: cur.valid && cur.setDigest != "" && cur.setDigest != setDigest,
		AddedSinceSnap:  addedSince,
	}
	if strings.TrimSpace(opts.Query) != "" {
		summary.MatchedTotal = len(candidates)
		summary.UnmatchedTotal = len(unmatched)
		summary.UnmatchedRefs = unmatched
	}
	return &ExhaustiveRecallResult{Count: len(notes), Notes: notes, Sweep: summary}, nil
}

// VerifySweepCoverage deterministically checks outside the LLM that 100% of active fragments
// in scope were read in full at their current HDP via mode="exhaustive".
func (a *App) VerifySweepCoverage(ctx context.Context, clientID string, scope SweepScopeInput) (*SweepCoverageCheckResult, error) {
	sp := strings.TrimSpace(scope.Space)
	if sp == "" {
		return nil, errors.New("groundedAnswer: sweepScope.space is required")
	}
	stratumRaw := firstNonEmptyStr(scope.Stratum, memindex.StratumPrimary)
	wantStratum, err := memindex.NormalizeStratum(stratumRaw)
	if err != nil {
		return nil, fmt.Errorf("groundedAnswer: invalid sweepScope.stratum %q", scope.Stratum)
	}
	entries, _, err := a.collectCanonicalActiveEntries(ctx, RecallOptions{
		ClientID: clientID,
		Space:    sp,
		Domain:   strings.TrimSpace(scope.Domain),
		Branch:   strings.TrimSpace(scope.Branch),
		AtCommit: strings.TrimSpace(scope.AtCommit),
		Stratum:  wantStratum,
	}, 0)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("groundedAnswer: sweepScope matched 0 active %s fragments in space %q", wantStratum, sp)
	}
	setDigest, maxSeq := computeCanonicalActiveSetDigest(entries)
	if wantDig := strings.TrimSpace(scope.SetDigest); wantDig != "" && !strings.EqualFold(wantDig, setDigest) {
		return nil, fmt.Errorf("groundedAnswer: sweepScope.setDigest %q no longer matches active Space snapshot %q (Space changed mid-audit; re-run exhaustive recall)", wantDig, setDigest)
	}

	readBySpace := make(map[string]map[int64]map[string]bool)
	var unread []ExhaustiveFragmentRef
	stratums := make(map[receipt.FragmentRef]string, len(entries))
	verifiedRead := 0

	for _, e := range entries {
		stratums[receipt.FragmentRef{Shard: e.frag.Shard, Seq: e.frag.Seq}] = e.stratum
		rm, loaded := readBySpace[e.frag.Shard]
		if !loaded {
			if a.Index != nil {
				rm = a.Index.LoadExhaustiveReadHDPs(ctx, e.frag.Shard)
			}
			readBySpace[e.frag.Shard] = rm
		}
		hdpLow := strings.ToLower(strings.TrimSpace(e.frag.HDP))
		if rm != nil && rm[e.frag.Seq][hdpLow] {
			verifiedRead++
		} else {
			unread = append(unread, ExhaustiveFragmentRef{
				Space: e.frag.Shard, Seq: e.frag.Seq, Path: e.frag.Path,
				Title: e.title, HDP: e.frag.HDP, Stratum: e.stratum,
			})
		}
	}

	complete := len(entries) > 0 && len(unread) == 0
	return &SweepCoverageCheckResult{
		OK: complete,
		Proof: &receipt.SweepCoverageProof{
			Space:        sp,
			Domain:       strings.TrimSpace(scope.Domain),
			Branch:       firstNonEmptyStr(scope.Branch, "main"),
			Stratum:      wantStratum,
			SetDigest:    setDigest,
			MaxSeq:       maxSeq,
			TotalActive:  len(entries),
			VerifiedRead: verifiedRead,
			Complete:     complete,
		},
		UnreadRefs:     unread,
		ActiveStratums: stratums,
	}, nil
}

// GroundedAnswerWithSweepRequest wraps memengine.GroundedAnswerInput with an optional universal-quantification SweepScope.
type GroundedAnswerWithSweepRequest struct {
	ClientID             string
	Principal            guard.Principal
	Claims               []receipt.Claim
	AllowUnanchoredDraft bool
	AutoAnchor           bool
	SweepScope           *SweepScopeInput
}

func (a *App) buildSweepCitationValidator(ctx context.Context, wantStratum string, stratums map[receipt.FragmentRef]string) func(receipt.FragmentRef) error {
	return func(ref receipt.FragmentRef) error {
		if wantStratum == memindex.StratumAll {
			return nil
		}
		if got, ok := stratums[ref]; ok {
			if got != wantStratum {
				return fmt.Errorf("groundedAnswer: epistemic_stratum_mismatch: citation %s#%d has stratum %q, but sweepScope requires %q", ref.Shard, ref.Seq, got, wantStratum)
			}
			return nil
		}
		rec, err := a.DB.GetFragment(ref.Shard, ref.Seq)
		if err != nil || rec.Seq == 0 || rec.Forgotten {
			return fmt.Errorf("groundedAnswer: cited fragment %s#%d not found", ref.Shard, ref.Seq)
		}
		var writers map[int64]string
		if a.Index != nil {
			writers = a.Index.NoteWriters(ctx, ref.Shard)
		}
		gotStratum, _, _ := a.ResolveFragmentStratumAndBasis(ctx, rec, nil, writers)
		if gotStratum != wantStratum {
			return fmt.Errorf("groundedAnswer: epistemic_stratum_mismatch: citation %s#%d has stratum %q, but sweepScope requires %q", ref.Shard, ref.Seq, gotStratum, wantStratum)
		}
		return nil
	}
}

// GroundedAnswerWithSweep enforces SweepScope completeness (100% exhaustive read) and citation stratum purity
// outside the LLM before delegating to Engine.GroundedAnswer.
func (a *App) GroundedAnswerWithSweep(ctx context.Context, req GroundedAnswerWithSweepRequest) (any, error) {
	var sweepProof *receipt.SweepCoverageProof
	var validateCite func(ref receipt.FragmentRef) error
	if req.SweepScope != nil {
		cov, err := a.VerifySweepCoverage(ctx, req.ClientID, *req.SweepScope)
		if err != nil {
			return nil, err
		}
		if !cov.OK {
			return map[string]any{
				"answer":           "",
				"ungrounded":       true,
				"receiptStatus":    "incomplete_sweep",
				"ungroundedReason": fmt.Sprintf("exhaustive sweep incomplete: %d of %d %s fragments unread (finish paging recall with mode=\"exhaustive\")", len(cov.UnreadRefs), cov.Proof.TotalActive, cov.Proof.Stratum),
				"sweepCoverage":    cov.Proof,
				"unreadRefs":       cov.UnreadRefs,
				"truthNote":        receipt.TruthNote,
			}, nil
		}
		sweepProof = cov.Proof
		validateCite = a.buildSweepCitationValidator(ctx, cov.Proof.Stratum, cov.ActiveStratums)
	}
	pr := req.Principal
	if pr.ID == "" {
		pr = guard.Principal{Type: "Agent", ID: "mcp:" + firstNonEmptyStr(req.ClientID, "mcp"), Level: memengine.DefaultPrivateNoteLevel}
	}
	return a.Engine.GroundedAnswer(ctx, memengine.GroundedAnswerInput{
		Claims:               req.Claims,
		Principal:            pr,
		AllowUnanchoredDraft: req.AllowUnanchoredDraft,
		AutoAnchor:           req.AutoAnchor,
		SweepCoverage:        sweepProof,
		ValidateCitation:     validateCite,
	})
}

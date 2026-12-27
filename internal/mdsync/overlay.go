package mdsync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-memory/internal/materialize"
)

var (
	reInlineReceiptToken = regexp.MustCompile(`\b(nektarr1\.[A-Za-z0-9_-]{20,})\b`)
	reSlotPathSlug       = regexp.MustCompile(`^#slot_[0-9]+_([a-z0-9_-]+)$`)
)

// SectionProofOverlay describes the cryptographic commitment and BSV anchoring state
// of one Markdown section inside a note.
type SectionProofOverlay struct {
	Slug       string `json:"slug"`
	Path       string `json:"path"`
	Heading    string `json:"heading"`
	Level      int    `json:"level"`
	LineStart  int    `json:"lineStart"`
	LineEnd    int    `json:"lineEnd"`
	StartByte  int    `json:"startByte"`
	EndByte    int    `json:"endByte"`
	Status     string `json:"status"`   // verified | modified | uncommitted
	Finality   string `json:"finality"` // block_settled | mempool_accepted | local_signed | uncommitted
	Seq        int64  `json:"seq,omitempty"`
	HDP        string `json:"hdp,omitempty"`
	Leaf       string `json:"leaf,omitempty"`
	CommitHash string `json:"commitHash,omitempty"`
	AnchorTxID string `json:"anchorTxid,omitempty"`
	BatchN     int64  `json:"batchN,omitempty"`
	CreatedAt  int64  `json:"createdAt,omitempty"`
}

// LockedStubOverlay locates one `[!LOCKED]` stub in the note with its encrypted status (never plaintext).
type LockedStubOverlay struct {
	Space      string `json:"space"`
	Seq        int64  `json:"seq"`
	EHPrefix   string `json:"ehPrefix,omitempty"`
	LineStart  int    `json:"lineStart"`
	LineEnd    int    `json:"lineEnd"`
	StartByte  int    `json:"startByte"`
	EndByte    int    `json:"endByte"`
	Exists     bool   `json:"exists"`
	Finality   string `json:"finality"`
	AnchorTxID string `json:"anchorTxid,omitempty"`
	CreatedAt  int64  `json:"createdAt,omitempty"`
}

// ReceiptProofOverlay carries the verified result for one inline `nektarr1.*` receipt token in a note.
type ReceiptProofOverlay struct {
	Token               string `json:"token"`
	Line                int    `json:"line"`
	StartByte           int    `json:"startByte"`
	EndByte             int    `json:"endByte"`
	OK                  bool   `json:"ok"`
	Verdict             string `json:"verdict"`            // PROVEN | DENIED | UNPROVABLE | VERIFIED | INVALID
	Finality            string `json:"finality,omitempty"` // block_settled | mempool_accepted | local_signed
	Shard               string `json:"shard,omitempty"`
	Answer              string `json:"answer,omitempty"`
	Reason              string `json:"reason,omitempty"`
	ReceiptHash         string `json:"receiptHash,omitempty"`
	DerivationsVerified int    `json:"derivationsVerified,omitempty"`
	CitationsChecked    int    `json:"citationsChecked,omitempty"`
	CitationsMined      int    `json:"citationsMined,omitempty"`
	CitationsBroadcast  int    `json:"citationsBroadcast,omitempty"`
	TraceText           string `json:"traceText,omitempty"`
}

// NoteProofSummary aggregates file-level proof metrics for editor status bars and inspectors.
type NoteProofSummary struct {
	VerifiedSections int      `json:"verifiedSections"`
	ModifiedSections int      `json:"modifiedSections"`
	UncommittedCount int      `json:"uncommittedCount"`
	LockedCount      int      `json:"lockedCount"`
	VerifiedReceipts int      `json:"verifiedReceipts"`
	InvalidReceipts  int      `json:"invalidReceipts"`
	HeadCommit       string   `json:"headCommit,omitempty"`
	LatestAnchorTxID string   `json:"latestAnchorTxid,omitempty"`
	Branches         []string `json:"branches,omitempty"`
}

// NoteProofOverlay is the complete per-note proof payload consumed by optional editor plugins.
type NoteProofOverlay struct {
	Space       string                `json:"space"`
	Path        string                `json:"path"`
	Sections    []SectionProofOverlay `json:"sections"`
	LockedStubs []LockedStubOverlay   `json:"lockedStubs"`
	Receipts    []ReceiptProofOverlay `json:"receipts"`
	Summary     NoteProofSummary      `json:"summary"`
	TruthNote   string                `json:"truthNote"`
}

// VerifiedTokenInfo abstracts token verification for ComputeNoteProofOverlay.
type VerifiedTokenInfo struct {
	OK            bool
	Reason        string
	ReceiptVerify *memengine.ReceiptVerification
}

type committedSectionInfo struct {
	seq        int64
	textSHA    string
	hdp        string
	leaf       string
	commitHash string
	anchorTxID string
	batchN     int64
	createdAt  int64
	finality   string
}

// ProofOverlayDeps bundles engine, store, and callbacks for ComputeNoteProofOverlay.
type ProofOverlayDeps struct {
	Engine       *memengine.Service
	DB           *store.DB
	ListBranches func(space string) ([]string, error)
	VerifyToken  func(ctx context.Context, tok string) *VerifiedTokenInfo
}

// ComputeNoteProofOverlay inspects live Markdown against committed Nektar Merkle fragments,
// BSV anchor status, encrypted `[!LOCKED]` stubs, and inline `nektarr1.*` receipt tokens.
func ComputeNoteProofOverlay(
	ctx context.Context,
	deps ProofOverlayDeps,
	space, relPath, content string,
) (*NoteProofOverlay, error) {
	if deps.Engine == nil || deps.DB == nil {
		return nil, errors.New("proof-overlay: service unavailable")
	}
	sp := strings.TrimSpace(space)
	if sp == "" {
		sp = memengine.PersonalSpace
	}
	cleanPath := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(relPath), "\\", "/"), "./")
	cleanPath = strings.TrimPrefix(cleanPath, "/")
	if cleanPath == "" {
		cleanPath = "note.md"
	}

	normContent := strings.ReplaceAll(content, "\r\n", "\n")
	plan := ParseMarkdownPlan(cleanPath, []byte(normContent))
	committed := loadCommittedSectionsMap(ctx, deps.Engine, deps.DB, sp, cleanPath)

	sections := buildSectionOverlays(normContent, plan.Sections, committed)
	stubs := buildLockedStubOverlays(deps.DB, normContent, plan.LockedStubs)
	receipts := buildReceiptOverlays(ctx, normContent, deps.VerifyToken)
	summary := buildProofSummary(ctx, deps, sp, sections, stubs, receipts)

	return &NoteProofOverlay{
		Space:       sp,
		Path:        cleanPath,
		Sections:    sections,
		LockedStubs: stubs,
		Receipts:    receipts,
		Summary:     summary,
		TruthNote:   receipt.TruthNote,
	}, nil
}

func loadCommittedSectionsMap(ctx context.Context, eng *memengine.Service, db *store.DB, space, relPath string) map[string]committedSectionInfo {
	out := make(map[string]committedSectionInfo)
	frags, err := db.ListFragments(space)
	if err != nil {
		return out
	}
	prefix := strings.ToLower(relPath) + "#"
	exact := strings.ToLower(relPath)
	for _, rec := range frags {
		if rec.Forgotten || rec.Level >= memengine.LockedNoteLevel || rec.Class == materialize.DocSpineClass || rec.Class == "retraction" {
			continue
		}
		pLow := strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(rec.Path, "\\", "/"), "/"))
		if pLow != exact && !strings.HasPrefix(pLow, prefix) {
			continue
		}
		plain, ok := eng.OpenLocalFragmentPreview(ctx, rec)
		if !ok {
			continue
		}
		info := committedSectionInfo{
			seq:        rec.Seq,
			textSHA:    normalizedSectionSHA(plain),
			hdp:        rec.HDP,
			leaf:       rec.Leaf,
			commitHash: rec.CommitHash,
			anchorTxID: rec.AnchorTxID,
			batchN:     rec.BatchN,
			createdAt:  rec.CreatedAt,
			finality:   fragmentFinality(rec.AnchorTxID, rec.BatchN),
		}
		if prev, exists := out[pLow]; !exists || info.seq > prev.seq {
			out[pLow] = info
		}
		if aliasKey := slotSectionAliasKey(exact, prefix, pLow); aliasKey != "" {
			if prev, exists := out[aliasKey]; !exists || info.seq > prev.seq {
				out[aliasKey] = info
			}
		}
	}
	return out
}

func slotSectionAliasKey(exact, prefix, pLow string) string {
	if !strings.HasPrefix(pLow, prefix) {
		return ""
	}
	m := reSlotPathSlug.FindStringSubmatch(pLow[len(exact):])
	if len(m) != 2 {
		return ""
	}
	slug := m[1]
	if slug == "body" {
		slug = "document"
	}
	return prefix + slug
}

func fragmentFinality(anchorTxID string, batchN int64) string {
	tx := strings.TrimSpace(anchorTxID)
	if tx != "" && batchN > 0 {
		return "block_settled"
	}
	if tx != "" {
		return "mempool_accepted"
	}
	return "local_signed"
}

func normalizedSectionSHA(text string) string {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	cleaned := make([]string, 0, len(lines))
	inLocked := false
	for _, ln := range lines {
		t := strings.TrimRight(ln, " \t")
		tr := strings.TrimSpace(t)
		if strings.HasPrefix(strings.ToUpper(tr), "> [!LOCKED]") {
			inLocked = true
			continue
		}
		if inLocked {
			if strings.HasPrefix(tr, ">") {
				continue
			}
			inLocked = false
		}
		if strings.Contains(t, "Sealed in Nektar Vault") || strings.Contains(t, "Sealed in Nektar (") || strings.Contains(tr, "{{NEKTAR_LOCK:") {
			continue
		}
		cleaned = append(cleaned, t)
	}
	norm := strings.TrimSpace(strings.Join(cleaned, "\n"))
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}

func buildSectionOverlays(src string, parsed []ParsedSection, committed map[string]committedSectionInfo) []SectionProofOverlay {
	out := make([]SectionProofOverlay, 0, len(parsed))
	wholeDoc, hasWhole := findWholeDocInfo(parsed, committed)
	for _, sec := range parsed {
		lineStart := byteOffsetToLine(src, sec.StartByte)
		lineEnd := byteOffsetToLine(src, max(sec.StartByte, sec.EndByte-1))
		ov := SectionProofOverlay{
			Slug:      sec.Slug,
			Path:      sec.Path,
			Heading:   sec.Heading,
			Level:     sec.Level,
			LineStart: lineStart,
			LineEnd:   lineEnd,
			StartByte: sec.StartByte,
			EndByte:   sec.EndByte,
			Status:    "uncommitted",
			Finality:  "uncommitted",
		}
		if info, ok := matchSectionCommit(sec, committed, wholeDoc, hasWhole); ok {
			ov.Seq = info.seq
			ov.HDP = info.hdp
			ov.Leaf = info.leaf
			ov.CommitHash = info.commitHash
			ov.AnchorTxID = info.anchorTxID
			ov.BatchN = info.batchN
			ov.CreatedAt = info.createdAt
			ov.Finality = info.finality
			if sec.SHA256Hex == info.textSHA || normalizedSectionSHA(sec.PublicText) == info.textSHA {
				ov.Status = "verified"
			} else {
				ov.Status = "modified"
			}
		}
		out = append(out, ov)
	}
	return out
}

func findWholeDocInfo(parsed []ParsedSection, committed map[string]committedSectionInfo) (committedSectionInfo, bool) {
	if len(parsed) == 0 {
		return committedSectionInfo{}, false
	}
	base, _, _ := strings.Cut(strings.ToLower(parsed[0].Path), "#")
	info, ok := committed[base]
	return info, ok
}

func matchSectionCommit(sec ParsedSection, committed map[string]committedSectionInfo, whole committedSectionInfo, hasWhole bool) (committedSectionInfo, bool) {
	if info, ok := committed[strings.ToLower(sec.Path)]; ok {
		return info, true
	}
	if hasWhole {
		return whole, true
	}
	return committedSectionInfo{}, false
}

func buildLockedStubOverlays(db *store.DB, src string, stubs []LockedStub) []LockedStubOverlay {
	out := make([]LockedStubOverlay, 0, len(stubs))
	for _, st := range stubs {
		ov := LockedStubOverlay{
			Space:     st.Memory,
			Seq:       st.Seq,
			EHPrefix:  st.EHPrefix,
			LineStart: byteOffsetToLine(src, st.StartByte),
			LineEnd:   byteOffsetToLine(src, max(st.StartByte, st.EndByte-1)),
			StartByte: st.StartByte,
			EndByte:   st.EndByte,
			Finality:  "uncommitted",
		}
		if rec, err := db.GetFragment(st.Memory, st.Seq); err == nil && !rec.Forgotten {
			ov.Exists = true
			ov.AnchorTxID = rec.AnchorTxID
			ov.CreatedAt = rec.CreatedAt
			ov.Finality = fragmentFinality(rec.AnchorTxID, rec.BatchN)
		}
		out = append(out, ov)
	}
	return out
}

func buildReceiptOverlays(ctx context.Context, src string, verifyToken func(ctx context.Context, tok string) *VerifiedTokenInfo) []ReceiptProofOverlay {
	matches := reInlineReceiptToken.FindAllStringSubmatchIndex(src, 64)
	if len(matches) == 0 {
		return []ReceiptProofOverlay{}
	}
	cache := make(map[string]*VerifiedTokenInfo)
	out := make([]ReceiptProofOverlay, 0, len(matches))
	for _, m := range matches {
		if len(m) < 4 {
			continue
		}
		start, end := m[2], m[3]
		tok := src[start:end]
		vr, seen := cache[tok]
		if !seen && verifyToken != nil {
			vr = verifyToken(ctx, tok)
			cache[tok] = vr
		}
		out = append(out, toReceiptOverlay(tok, byteOffsetToLine(src, start), start, end, vr))
	}
	return out
}

func toReceiptOverlay(tok string, line, start, end int, vr *VerifiedTokenInfo) ReceiptProofOverlay {
	ov := ReceiptProofOverlay{
		Token:     tok,
		Line:      line,
		StartByte: start,
		EndByte:   end,
		OK:        false,
		Verdict:   "INVALID",
		Reason:    "verification failed",
	}
	if vr == nil {
		return ov
	}
	ov.OK = vr.OK
	ov.Reason = vr.Reason
	ov.Verdict = classifyOverlayVerdict(vr)
	if vr.ReceiptVerify != nil {
		populateReceiptVerifyFields(&ov, vr.ReceiptVerify)
	}
	return ov
}

func populateReceiptVerifyFields(ov *ReceiptProofOverlay, rv *memengine.ReceiptVerification) {
	ov.Finality = rv.Finality
	ov.ReceiptHash = rv.ReceiptHash
	ov.DerivationsVerified = rv.DerivationsVerified
	ov.CitationsChecked = rv.CitationsChecked
	ov.CitationsMined = rv.CitationsMined
	ov.CitationsBroadcast = rv.CitationsBroadcast
	ov.TraceText = rv.TraceText
	if rv.Receipt != nil {
		ov.Answer = strings.TrimSpace(rv.Receipt.Answer)
		if len(rv.Receipt.FragmentRefs) > 0 {
			ov.Shard = strings.TrimSpace(rv.Receipt.FragmentRefs[0].Shard)
		}
	}
	if ov.Answer == "" && ov.TraceText != "" {
		first, _, _ := strings.Cut(ov.TraceText, "\n")
		ov.Answer = strings.TrimSpace(first)
	}
	if ov.Shard == "" {
		ov.Shard = extractShardTag(ov.TraceText)
	}
	if ov.Reason == "" {
		ov.Reason = rv.Reason
	}
}

func extractShardTag(trace string) string {
	for _, ln := range strings.Split(trace, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(ln), "shard:"); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

func classifyOverlayVerdict(vr *VerifiedTokenInfo) string {
	if !vr.OK {
		return "INVALID"
	}
	if vr.ReceiptVerify != nil {
		lowTrace := strings.ToLower(vr.ReceiptVerify.TraceText + " " + vr.Reason)
		if strings.Contains(lowTrace, "denied") || strings.Contains(lowTrace, "forbid") {
			return "DENIED"
		}
		if strings.Contains(lowTrace, "unprovable") {
			return "UNPROVABLE"
		}
		if vr.ReceiptVerify.DerivationsVerified > 0 {
			return "PROVEN"
		}
	}
	return "VERIFIED"
}

func buildProofSummary(
	ctx context.Context,
	deps ProofOverlayDeps,
	space string,
	sections []SectionProofOverlay,
	stubs []LockedStubOverlay,
	receipts []ReceiptProofOverlay,
) NoteProofSummary {
	var sum NoteProofSummary
	sum.LockedCount = len(stubs)
	for _, s := range sections {
		switch s.Status {
		case "verified":
			sum.VerifiedSections++
		case "modified":
			sum.ModifiedSections++
		default:
			sum.UncommittedCount++
		}
		if s.AnchorTxID != "" && sum.LatestAnchorTxID == "" {
			sum.LatestAnchorTxID = s.AnchorTxID
		}
	}
	for _, r := range receipts {
		if r.OK {
			sum.VerifiedReceipts++
		} else {
			sum.InvalidReceipts++
		}
	}
	if commits, err := deps.Engine.RepoLog(ctx, space, "main", 1); err == nil && len(commits) > 0 {
		sum.HeadCommit = commits[0].CommitHash
	}
	if deps.ListBranches != nil {
		if names, err := deps.ListBranches(space); err == nil {
			sum.Branches = names
		}
	}
	return sum
}

func enrichTraceFromRemoteReceipt(traceText string, recObj map[string]any) string {
	if ans, _ := recObj["answer"].(string); strings.TrimSpace(ans) != "" {
		if traceText == "" {
			traceText = ans
		} else if !strings.Contains(traceText, ans) {
			traceText = ans + "\n" + traceText
		}
	}
	refs, _ := recObj["fragmentRefs"].([]any)
	if len(refs) == 0 {
		return traceText
	}
	firstRef, _ := refs[0].(map[string]any)
	if sh, _ := firstRef["shard"].(string); strings.TrimSpace(sh) != "" {
		traceText = strings.TrimSpace(traceText) + "\nshard:" + strings.TrimSpace(sh)
	}
	return traceText
}

// RemoteMapToReceiptVerification decodes a Judge remote verification JSON map into memengine.ReceiptVerification.
func RemoteMapToReceiptVerification(tok string, remote map[string]any) *memengine.ReceiptVerification {
	if remote == nil {
		return nil
	}
	asInt := func(k string) int {
		if f, ok := remote[k].(float64); ok {
			return int(f)
		}
		return 0
	}
	asStr := func(k string) string {
		s, _ := remote[k].(string)
		return s
	}
	okVal, _ := remote["ok"].(bool)
	traceText := asStr("traceText")
	if recObj, ok := remote["receipt"].(map[string]any); ok {
		traceText = enrichTraceFromRemoteReceipt(traceText, recObj)
	}
	return &memengine.ReceiptVerification{
		OK:                  okVal,
		Verdict:             asStr("verdict"),
		Finality:            asStr("finality"),
		Reason:              asStr("reason"),
		ReceiptHash:         asStr("receiptHash"),
		ReceiptToken:        tok,
		DerivationsVerified: asInt("derivationsVerified"),
		CitationsChecked:    asInt("citationsChecked"),
		CitationsMined:      asInt("citationsMined"),
		CitationsBroadcast:  asInt("citationsBroadcast"),
		TraceText:           traceText,
	}
}

func byteOffsetToLine(s string, offset int) int {
	if offset <= 0 {
		return 1
	}
	if offset > len(s) {
		offset = len(s)
	}
	return strings.Count(s[:offset], "\n") + 1
}

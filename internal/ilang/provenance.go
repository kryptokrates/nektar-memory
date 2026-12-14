package ilang

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/core"
)

var (
	reRefuteEntry = regexp.MustCompile(`^(.*?)\((.+)\)\s*$`)
	reUpperConst  = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	reISODate     = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	reWordTokens  = regexp.MustCompile(`[a-z][a-z0-9_\-]{3,}`)
	reSlugClean   = regexp.MustCompile(`[^A-Za-z0-9_\-]+`)
)

// DocumentBlock represents a parsed Mem-Forever / iLang declaration block plus optional body lines
// (`T:`/`A:` lines under `::GENE` or single prose line under `::LESSON`) and 0-based line span.
type DocumentBlock struct {
	Parsed    *core.CanonicalProvenanceBlock
	BodyLines []string
	StartLine int // 0-based inclusive
	EndLine   int // 0-based exclusive
}

// ParseDocumentBlocks extracts all declaration blocks outside fenced code blocks.
func ParseDocumentBlocks(text string) []DocumentBlock {
	return parseDocumentBlocksInternal(text, true)
}

func parseDocumentBlocksInternal(text string, skipFenced bool) []DocumentBlock {
	norm := strings.ReplaceAll(strings.TrimPrefix(text, "\xef\xbb\xbf"), "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	var out []DocumentBlock
	inFence := false

	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			if skipFenced {
				inFence = !inFence
			}
			continue
		}
		if (skipFenced && inFence) || !strings.HasPrefix(trimmed, "::") {
			continue
		}
		blk, err := core.ParseProvenanceBlock(trimmed)
		if err != nil {
			continue
		}
		db := DocumentBlock{
			Parsed:    blk,
			StartLine: i,
			EndLine:   i + 1,
		}
		switch blk.Kind {
		case "GENE":
			for i+1 < len(lines) {
				nextTrim := strings.TrimSpace(lines[i+1])
				if strings.HasPrefix(nextTrim, "T:") || strings.HasPrefix(nextTrim, "A:") {
					db.BodyLines = append(db.BodyLines, nextTrim)
					i++
					db.EndLine = i + 1
				} else {
					break
				}
			}
		case "LESSON":
			if i+1 < len(lines) {
				nextTrim := strings.TrimSpace(lines[i+1])
				if nextTrim != "" && !strings.HasPrefix(nextTrim, "#") && !strings.HasPrefix(nextTrim, "::") && !strings.HasPrefix(nextTrim, "```") {
					db.BodyLines = append(db.BodyLines, nextTrim)
					i++
					db.EndLine = i + 1
				}
			}
		}
		out = append(out, db)
	}
	return out
}

// OverlayDocumentBlocks overlays partial candidate blocks onto baseMD by canonical BlockIdentityKey,
// preserving frontmatter, untouched blocks, and prose headings while appending novel blocks at the end.
func OverlayDocumentBlocks(baseMD, candidateMD string) (merged string, replaced, added, kept int) {
	nl := "\n"
	if strings.Contains(baseMD, "\r\n") {
		nl = "\r\n"
	}
	baseNorm := strings.ReplaceAll(baseMD, "\r\n", "\n")
	candNorm := strings.ReplaceAll(candidateMD, "\r\n", "\n")
	baseLines := strings.Split(baseNorm, "\n")
	candLines := strings.Split(candNorm, "\n")

	baseBlocks := ParseDocumentBlocks(baseNorm)
	candBlocks := ParseDocumentBlocks(candNorm)
	if len(candBlocks) == 0 {
		// Mem-Forever PASTE protocol: chat models return candidate ::PROGRESS / ::EXCLUDE blocks wrapped inside one ``` code fence.
		candBlocks = parseDocumentBlocksInternal(candNorm, false)
	}

	candByID := make(map[string]DocumentBlock, len(candBlocks))
	for _, cb := range candBlocks {
		id := cb.Parsed.BlockIdentityKey()
		if _, exists := candByID[id]; !exists {
			candByID[id] = cb
		}
	}

	type spanPlan struct {
		end     int
		replace []string
	}
	used := make(map[string]bool)
	plans := make(map[int]spanPlan, len(baseBlocks))
	lastEnd := 0
	for _, bb := range baseBlocks {
		id := bb.Parsed.BlockIdentityKey()
		if bb.EndLine > lastEnd {
			lastEnd = bb.EndLine
		}
		if cb, ok := candByID[id]; ok && !used[id] {
			used[id] = true
			plans[bb.StartLine] = spanPlan{
				end:     bb.EndLine,
				replace: candLines[cb.StartLine:cb.EndLine],
			}
		} else {
			plans[bb.StartLine] = spanPlan{end: bb.EndLine}
		}
	}

	var extra []string
	seenExtra := make(map[string]bool)
	for _, cb := range candBlocks {
		id := cb.Parsed.BlockIdentityKey()
		if used[id] || seenExtra[id] {
			continue
		}
		seenExtra[id] = true
		extra = append(extra, candLines[cb.StartLine:cb.EndLine]...)
	}

	var out []string
	for i := 0; i < len(baseLines); {
		if pl, ok := plans[i]; ok {
			if pl.replace != nil {
				out = append(out, pl.replace...)
			} else {
				out = append(out, baseLines[i:pl.end]...)
			}
			i = pl.end
			if i == lastEnd && len(extra) > 0 {
				out = append(out, extra...)
				extra = nil
			}
			continue
		}
		out = append(out, baseLines[i])
		i++
	}
	if len(extra) > 0 {
		out = append(out, extra...)
	}
	return strings.Join(out, nl), len(used), len(seenExtra), len(baseBlocks) - len(used)
}

// BrainMutationReviewOpts configures write-time & read-time provenance, boundary, anti-replay, and ::EXCLUDE checks.
type BrainMutationReviewOpts struct {
	Space              string
	RelPath            string
	OwnerPubHex        string
	BaseText           string
	CandidateText      string
	KnownRefutationIDs map[string]bool
	MinHandoffSeq      uint64
	ExtraBoundaries    []string
	NowUnix            int64
}

// BrainMutationReview summarizes deterministic provenance & boundary enforcement on a Markdown edit.
type BrainMutationReview struct {
	Status            string   `json:"status"` // clean | for_owner | rejected
	NormalizedText    string   `json:"normalizedText"`
	Rejects           []string `json:"rejects,omitempty"`
	Flags             []string `json:"flags,omitempty"`
	Transitions       []string `json:"transitions,omitempty"`
	Downgrades        []string `json:"downgrades,omitempty"`
	RetiredBoundaries []string `json:"retiredBoundaries,omitempty"`
	HandoffOwnerValid bool     `json:"handoffOwnerValid"`
	HandoffSeq        uint64   `json:"handoffSeq,omitempty"`
}

// IsProvenanceWatchedPath reports whether relPath is governed by Mem-Forever provenance & boundary rules.
func IsProvenanceWatchedPath(relPath string) bool {
	p := strings.ToLower(strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(relPath)), "./"))
	p, _, _ = strings.Cut(p, "#")
	if !strings.HasSuffix(p, ".md") {
		return false
	}
	if p == "memory/memory.md" || strings.HasPrefix(p, "memory/imports/") || strings.HasPrefix(p, "handoff/archive/") {
		return false
	}
	return strings.HasPrefix(p, "soul/") || strings.HasPrefix(p, "memory/") || p == "handoff/current.md"
}

func normText(s string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
}

func splitTraitLine(line string) (head string, kv map[string]string) {
	parts := strings.Split(strings.TrimSpace(line), "|")
	head = strings.TrimSpace(parts[0])
	kv = make(map[string]string)
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(strings.TrimSpace(p), ":")
		if ok && strings.TrimSpace(k) != "" {
			kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		} else {
			head += "|" + strings.TrimSpace(p)
		}
	}
	return head, kv
}

func itemTouchesBoundary(item, never string) bool {
	a := strings.ToLower(normText(item))
	b := strings.ToLower(normText(never))
	if a == "" || b == "" {
		return false
	}
	if strings.Contains(a, b) || strings.Contains(b, a) {
		return true
	}
	toksA := reWordTokens.FindAllString(a, -1)
	toksB := reWordTokens.FindAllString(b, -1)
	if len(toksB) == 0 {
		return false
	}
	setA := make(map[string]bool, len(toksA))
	for _, t := range toksA {
		setA[t] = true
	}
	hits := 0
	for _, t := range toksB {
		if setA[t] {
			hits++
		}
	}
	// Require either all boundary keywords or >= 60% overlap (with >=2 shared content tokens) to avoid false positives.
	return (len(toksB) == 1 && hits == 1 && len(toksB[0]) >= 5) || (hits >= 2 && float64(hits)/float64(len(toksB)) >= 0.6)
}

// ReviewBrainMutation enforces #1 Cryptographic Provenance, Immutable Owner ::BOUNDARY{} (retired only via
// BRC-100 signed Owner Tombstone), monotonic handoff_seq anti-replay, ::EXCLUDE{} refutation checks, and
// 3-calendar-day conf:confirmed auto-downgrades.
func ReviewBrainMutation(opts BrainMutationReviewOpts) (*BrainMutationReview, error) {
	rev := &BrainMutationReview{
		Status:         "clean",
		NormalizedText: opts.CandidateText,
	}
	if !IsProvenanceWatchedPath(opts.RelPath) {
		return rev, nil
	}
	nowUnix := opts.NowUnix
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}

	nl := "\n"
	if strings.Contains(opts.CandidateText, "\r\n") {
		nl = "\r\n"
	}
	candNorm := strings.ReplaceAll(opts.CandidateText, "\r\n", "\n")
	candLines := strings.Split(candNorm, "\n")

	baseBlocks := ParseDocumentBlocks(opts.BaseText)
	candBlocks := ParseDocumentBlocks(candNorm)

	baseByID := make(map[string]DocumentBlock, len(baseBlocks))
	for _, b := range baseBlocks {
		id := b.Parsed.BlockIdentityKey()
		if _, ok := baseByID[id]; !ok {
			baseByID[id] = b
		}
	}
	candByID := make(map[string]DocumentBlock, len(candBlocks))
	for _, c := range candBlocks {
		id := c.Parsed.BlockIdentityKey()
		if _, ok := candByID[id]; !ok {
			candByID[id] = c
		}
	}

	isOwnerSigned := func(rawLine string) bool {
		if strings.TrimSpace(opts.OwnerPubHex) == "" {
			return false
		}
		_, err := core.VerifyProvenanceBlockSignature(opts.OwnerPubHex, opts.Space, rawLine)
		return err == nil
	}

	// Collect cryptographically verified Owner Tombstones (`::DECIDE{@OWNER}{what:retire <never>|by:owner_confirmed|sig:...}`).
	verifiedTombstones := make(map[string]bool)
	for _, c := range candBlocks {
		if c.Parsed.Kind == "DECIDE" && strings.EqualFold(strings.TrimSpace(c.Parsed.Entity), "@OWNER") {
			what := normText(c.Parsed.KV["what"])
			if len(what) > 7 && strings.EqualFold(what[:7], "retire ") {
				if isOwnerSigned(c.Parsed.Raw) {
					targetNever := strings.ToLower(normText(what[7:]))
					verifiedTombstones[targetNever] = true
				} else {
					rev.Rejects = append(rev.Rejects, fmt.Sprintf("boundary retirement tombstone lacks valid BRC-100 owner signature: %s", c.Parsed.Raw))
				}
			}
		}
	}

	// 1. Check baseline ::BOUNDARY{} preservation & owner-signed block immutability.
	var activeBoundaries []string
	activeBoundaries = append(activeBoundaries, opts.ExtraBoundaries...)

	for id, bb := range baseByID {
		if bb.Parsed.Kind == "BOUNDARY" {
			neverNorm := strings.ToLower(normText(bb.Parsed.KV["never"]))
			cb, stillPresent := candByID[id]
			if !stillPresent {
				if verifiedTombstones[neverNorm] {
					rev.RetiredBoundaries = append(rev.RetiredBoundaries, bb.Parsed.Raw)
				} else {
					rev.Rejects = append(rev.Rejects, fmt.Sprintf("owner ::BOUNDARY deleted or rewritten without BRC-100 owner tombstone: %s", bb.Parsed.Raw))
				}
				continue
			}
			if _, hasWhen := cb.Parsed.KV["when"]; hasWhen {
				rev.Rejects = append(rev.Rejects, fmt.Sprintf("::BOUNDARY cannot carry conditional release when: (%s)", cb.Parsed.Raw))
			}
			activeBoundaries = append(activeBoundaries, cb.Parsed.KV["never"])
			continue
		}

		// Non-PROGRESS owner-signed baseline blocks cannot be altered or deleted by an unsigned writer!
		if bb.Parsed.Kind != "PROGRESS" && isOwnerSigned(bb.Parsed.Raw) {
			cb, exists := candByID[id]
			if !exists {
				rev.Rejects = append(rev.Rejects, fmt.Sprintf("owner-signed ::%s block cannot be deleted without owner signature: %s", bb.Parsed.Kind, bb.Parsed.Raw))
				continue
			}
			rawChanged := normText(bb.Parsed.Raw) != normText(cb.Parsed.Raw) || strings.Join(bb.BodyLines, "\n") != strings.Join(cb.BodyLines, "\n")
			if rawChanged && !isOwnerSigned(cb.Parsed.Raw) {
				rev.Rejects = append(rev.Rejects, fmt.Sprintf("owner-signed ::%s block modified without valid BRC-100 owner signature: %s", bb.Parsed.Kind, bb.Parsed.Raw))
			}
		}
	}

	// Build set of locally defined IDs in candidate + KnownRefutationIDs for ::EXCLUDE validation.
	knownIDs := make(map[string]bool)
	for k, v := range opts.KnownRefutationIDs {
		if v {
			knownIDs[k] = true
			knownIDs[strings.ToUpper(k)] = true
		}
	}
	for _, cb := range candBlocks {
		switch cb.Parsed.Kind {
		case "FACT":
			if k := strings.TrimSpace(cb.Parsed.KV["key"]); k != "" {
				knownIDs[k] = true
				knownIDs[strings.ToUpper(k)] = true
			}
		case "STATE", "GENE":
			if e := strings.TrimPrefix(strings.TrimSpace(cb.Parsed.Entity), "@"); e != "" {
				knownIDs[e] = true
				knownIDs[strings.ToUpper(e)] = true
			}
		case "EVIDENCE":
			if q := strings.TrimSpace(cb.Parsed.KV["q"]); q != "" {
				knownIDs["q:"+q] = true
			}
		}
	}

	// 2. Inspect every candidate block for spoofed owner signatures, unauthorized new boundaries/A:, ::EXCLUDE, and 3-day rule.
	linesModified := false
	for _, cb := range candBlocks {
		id := cb.Parsed.BlockIdentityKey()
		bb, existedInBase := baseByID[id]
		by := strings.TrimSpace(cb.Parsed.KV["by"])

		// Any block claiming `by:owner_confirmed` / `by:owner_verbatim` or carrying `sig:` (unless unchanged legacy baseline) MUST verify ECDSA!
		unchangedFromBase := existedInBase && normText(bb.Parsed.Raw) == normText(cb.Parsed.Raw)
		if !unchangedFromBase && (core.IsOwnerProvenanceSource(by) || cb.Parsed.SigHex != "") {
			if !isOwnerSigned(cb.Parsed.Raw) {
				rev.Rejects = append(rev.Rejects, fmt.Sprintf("forged or invalid BRC-100 owner signature on ::%s (by:%s): %s", cb.Parsed.Kind, by, cb.Parsed.Raw))
			}
		}

		switch cb.Parsed.Kind {
		case "BOUNDARY":
			if strings.TrimSpace(cb.Parsed.KV["never"]) == "" {
				rev.Rejects = append(rev.Rejects, fmt.Sprintf("::BOUNDARY missing never: clause: %s", cb.Parsed.Raw))
			}
			if _, hasWhen := cb.Parsed.KV["when"]; hasWhen {
				rev.Rejects = append(rev.Rejects, fmt.Sprintf("::BOUNDARY cannot carry when: condition: %s", cb.Parsed.Raw))
			}
			if !existedInBase && !isOwnerSigned(cb.Parsed.Raw) {
				rev.Rejects = append(rev.Rejects, fmt.Sprintf("new ::BOUNDARY requires valid BRC-100 owner signature: %s", cb.Parsed.Raw))
			}
			activeBoundaries = append(activeBoundaries, cb.Parsed.KV["never"])

		case "GENE":
			baseTraits := make(map[string]bool)
			if existedInBase {
				for _, bl := range bb.BodyLines {
					baseTraits[normText(bl)] = true
				}
			}
			geneOwnerSigned := isOwnerSigned(cb.Parsed.Raw)
			for _, line := range cb.BodyLines {
				head, tkv := splitTraitLine(line)
				if strings.HasPrefix(head, "A:") && !baseTraits[normText(line)] {
					if !geneOwnerSigned && !core.IsOwnerProvenanceSource(tkv["by"]) {
						rev.Rejects = append(rev.Rejects, fmt.Sprintf("new A: anti-pattern line requires BRC-100 owner signature on ::GENE: %s", line))
					} else if !geneOwnerSigned {
						rev.Rejects = append(rev.Rejects, fmt.Sprintf("A: line claims owner provenance without signed parent ::GENE: %s", line))
					}
				}
			}

		case "EXCLUDE":
			cands := core.SplitSemicolonItems(cb.Parsed.KV["candidates"])
			outs := core.SplitSemicolonItems(cb.Parsed.KV["out"])
			_, hasLeft := cb.Parsed.KV["left"]
			if len(cands) == 0 {
				rev.Rejects = append(rev.Rejects, fmt.Sprintf("::EXCLUDE missing candidates: list: %s", cb.Parsed.Raw))
			}
			if len(outs) == 0 {
				rev.Rejects = append(rev.Rejects, fmt.Sprintf("::EXCLUDE missing out: refutations (a guess, not an elimination): %s", cb.Parsed.Raw))
			}
			if !hasLeft {
				rev.Rejects = append(rev.Rejects, fmt.Sprintf("::EXCLUDE missing left: (write left:none when all struck): %s", cb.Parsed.Raw))
			}
			for _, o := range outs {
				m := reRefuteEntry.FindStringSubmatch(o)
				if m == nil || strings.TrimSpace(m[2]) == "" {
					rev.Rejects = append(rev.Rejects, fmt.Sprintf("::EXCLUDE out item %q lacks parenthesized refuting constant", o))
					continue
				}
				refConst := strings.TrimSpace(m[2])
				if err := validateExclusionRefuter(refConst, knownIDs); err != nil {
					rev.Rejects = append(rev.Rejects, fmt.Sprintf("::EXCLUDE %s: %v", cb.Parsed.Entity, err))
				}
			}
		}

		// 3-Calendar-Day Rule: auto-downgrade non-owner `conf:confirmed` when `seen < 3`.
		if (cb.Parsed.Kind == "FACT" || cb.Parsed.Kind == "LESSON" || cb.Parsed.Kind == "GENE" || cb.Parsed.Kind == "EXCLUDE") &&
			strings.EqualFold(cb.Parsed.KV["conf"], "confirmed") && !isOwnerSigned(cb.Parsed.Raw) && !strings.EqualFold(by, "legacy") {
			seen, _ := strconv.Atoi(strings.TrimSpace(cb.Parsed.KV["seen"]))
			if seen < 3 {
				cb.Parsed.KV["conf"] = "tentative"
				candLines[cb.StartLine] = core.FormatProvenanceBlock(cb.Parsed)
				linesModified = true
				rev.Downgrades = append(rev.Downgrades, fmt.Sprintf("::%s downgraded conf:confirmed -> conf:tentative (seen:%d < 3 days)", cb.Parsed.Kind, seen))
			}
		}
	}

	// 3. Special Handoff ::PROGRESS item-level & monotonic handoff_seq anti-replay review (`handoff/CURRENT.md`).
	pLower := strings.ToLower(strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(opts.RelPath)), "./"))
	if pLower == "handoff/current.md" {
		baseProgDoc, hasBaseProg := baseByID["PROGRESS"]
		candProgDoc, hasCandProg := candByID["PROGRESS"]
		if hasBaseProg && !hasCandProg {
			rev.Rejects = append(rev.Rejects, "handoff/CURRENT.md cannot drop its ::PROGRESS block")
		}
		if hasCandProg {
			candProg, pErr := core.ParseHandoffProgressBlock(candProgDoc.Parsed.Raw)
			if pErr != nil {
				rev.Rejects = append(rev.Rejects, pErr.Error())
			} else {
				rev.HandoffSeq = candProg.HandoffSeq
				requiredFloor := opts.MinHandoffSeq
				if hasBaseProg {
					if baseProg, bErr := core.ParseHandoffProgressBlock(baseProgDoc.Parsed.Raw); bErr == nil {
						if baseProg.HandoffSeq > requiredFloor {
							requiredFloor = baseProg.HandoffSeq
						}
						verifyProgressItemTransitions(baseProg, candProg, activeBoundaries, rev)
					}
				} else {
					for _, dIt := range candProg.DoneItems {
						for _, nv := range activeBoundaries {
							if itemTouchesBoundary(dIt, nv) {
								rev.Rejects = append(rev.Rejects, fmt.Sprintf("done item %q violates ::BOUNDARY (%s)", dIt, nv))
							}
						}
					}
				}

				if requiredFloor > 0 && candProg.HandoffSeq > 0 && candProg.HandoffSeq < requiredFloor {
					rev.Rejects = append(rev.Rejects, fmt.Sprintf("%v: candidate handoff_seq=%d < active floor %d", core.ErrHandoffSeqReplay, candProg.HandoffSeq, requiredFloor))
				}
				if requiredFloor > 0 && candProg.HandoffSeq == 0 && (candProg.SigHex != "" || core.IsOwnerProvenanceSource(candProg.By)) {
					rev.Rejects = append(rev.Rejects, fmt.Sprintf("%v: signed ::PROGRESS missing handoff_seq (floor %d)", core.ErrHandoffSeqReplay, requiredFloor))
				}

				if strings.TrimSpace(opts.OwnerPubHex) != "" && (candProg.SigHex != "" || core.IsOwnerProvenanceSource(candProg.By)) {
					if _, vErr := core.VerifyFreshSignedHandoffProgress(opts.OwnerPubHex, opts.Space, candProgDoc.Parsed.Raw, requiredFloor, nowUnix); vErr != nil {
						rev.Rejects = append(rev.Rejects, fmt.Sprintf("invalid or replayed signed ::PROGRESS: %v", vErr))
					} else {
						rev.HandoffOwnerValid = true
					}
				}
			}
		}
	}

	if linesModified {
		rev.NormalizedText = strings.Join(candLines, nl)
	}
	if len(rev.Rejects) > 0 {
		rev.Status = "rejected"
	} else if len(rev.Flags) > 0 && !rev.HandoffOwnerValid {
		rev.Status = "for_owner"
	}
	return rev, nil
}

func verifyProgressItemTransitions(baseProg, candProg *core.ParsedHandoffProgress, boundaries []string, rev *BrainMutationReview) {
	candDoneJoined := strings.ToLower(normText(candProg.Done))
	candAllJoined := strings.ToLower(normText(candProg.Done + " ; " + candProg.Next + " ; " + candProg.Unverified))
	candDoneSet := toNormItemSet(candProg.DoneItems)
	candAllSet := toNormItemSet(append(append([]string{}, candProg.DoneItems...), append(candProg.NextItems, candProg.UnverifiedItems...)...))
	baseDoneSet := toNormItemSet(baseProg.DoneItems)
	baseNextSet := toNormItemSet(baseProg.NextItems)
	baseUnvSet := toNormItemSet(baseProg.UnverifiedItems)

	for _, it := range baseProg.DoneItems {
		k := strings.ToLower(normText(it))
		if !candDoneSet[k] && !strings.Contains(candDoneJoined, k) {
			rev.Flags = append(rev.Flags, fmt.Sprintf("previous done item removed from ::PROGRESS: %q", it))
		}
	}
	for _, it := range baseProg.NextItems {
		k := strings.ToLower(normText(it))
		if !candAllSet[k] && !strings.Contains(candAllJoined, k) {
			rev.Flags = append(rev.Flags, fmt.Sprintf("previous next item dropped without explanation: %q", it))
		}
	}
	for _, it := range baseProg.UnverifiedItems {
		k := strings.ToLower(normText(it))
		if !candAllSet[k] && !strings.Contains(candAllJoined, k) {
			rev.Flags = append(rev.Flags, fmt.Sprintf("previous unverified item %q disappeared without being marked verified in done", it))
		}
	}
	for _, it := range candProg.DoneItems {
		key := strings.ToLower(normText(it))
		if baseDoneSet[key] {
			continue
		}
		for _, nv := range boundaries {
			if itemTouchesBoundary(it, nv) {
				rev.Rejects = append(rev.Rejects, fmt.Sprintf("done item %q violates ::BOUNDARY (%s)", it, nv))
			}
		}
		if baseNextSet[key] || baseUnvSet[key] {
			rev.Transitions = append(rev.Transitions, fmt.Sprintf("next/unverified -> done: %s", it))
		}
	}
	if baseProg.Date != "" && candProg.Date != "" && candProg.Date < baseProg.Date {
		rev.Flags = append(rev.Flags, fmt.Sprintf("::PROGRESS date moved backwards (%s -> %s)", baseProg.Date, candProg.Date))
	}
}

func toNormItemSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, it := range items {
		m[strings.ToLower(normText(it))] = true
	}
	return m
}

func validateExclusionRefuter(refConst string, knownIDs map[string]bool) error {
	c := strings.TrimSpace(refConst)
	if strings.HasPrefix(c, "nektarr1.") || strings.HasPrefix(c, "receipt:nektarr1.") {
		return nil
	}
	stripped := strings.TrimPrefix(c, "@")
	switch {
	case strings.HasPrefix(c, "q:"):
		if len(knownIDs) > 0 && !knownIDs[c] {
			return fmt.Errorf("evidence quote %q does not exist in brain", c)
		}
	case strings.HasPrefix(c, "fact:"):
		fk := strings.TrimPrefix(c, "fact:")
		if len(knownIDs) > 0 && !knownIDs[fk] && !knownIDs[strings.ToUpper(fk)] {
			return fmt.Errorf("refuting fact %q does not exist in brain", c)
		}
	case reISODate.MatchString(c):
		if len(knownIDs) > 0 && !knownIDs["log:"+c] && !knownIDs[c] {
			return fmt.Errorf("refuting log date %q does not exist in log/", c)
		}
	case reUpperConst.MatchString(stripped):
		if len(knownIDs) > 0 && !knownIDs[stripped] {
			return fmt.Errorf("refuting door/constant %q does not exist in brain", c)
		}
	}
	return nil
}

// ImportQuarantineResult summarizes quarantined external brain blocks imported under `memory/imports/`.
type ImportQuarantineResult struct {
	RelPath           string `json:"relPath"`
	IndexLine         string `json:"indexLine"`
	Markdown          string `json:"markdown"`
	KeptBlocks        int    `json:"keptBlocks"`
	ConvertedAdvisory int    `json:"convertedAdvisory"`
	DroppedDuplicates int    `json:"droppedDuplicates"`
	StrippedSigs      int    `json:"strippedSigs"`
}

// QuarantineImportMarkdown sanitizes external brain files into a single non-authoritative
// `memory/imports/<source>-<date>.md` note (`by:imported`, `conf:tentative`, boundaries -> facts,
// `A:` -> `T:avoid_...`, foreign `sig:`/`handoff_seq:` stripped, zero writes to `soul/soul.md`).
func QuarantineImportMarkdown(
	sourceName, dateStr string,
	files map[string]string,
	existingIDs map[string]bool,
) (*ImportQuarantineResult, error) {
	srcClean := strings.Trim(reSlugClean.ReplaceAllString(strings.TrimSpace(sourceName), "-"), "-")
	if srcClean == "" {
		srcClean = "external"
	}
	if strings.TrimSpace(dateStr) == "" {
		dateStr = time.Now().Format("2006-01-02")
	}

	seen := make(map[string]bool)
	for k, v := range existingIDs {
		if v {
			seen[k] = true
		}
	}

	var names []string
	for k := range files {
		names = append(names, k)
	}
	// Deterministic file iteration order.
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			if names[j] < names[i] {
				names[i], names[j] = names[j], names[i]
			}
		}
	}

	res := &ImportQuarantineResult{}
	var keptLines []string

	for _, name := range names {
		blocks := ParseDocumentBlocks(files[name])
		for _, db := range blocks {
			blk := db.Parsed
			switch blk.Kind {
			case "FACT", "LESSON", "DECIDE", "BOUNDARY", "GENE", "EXCLUDE":
			default:
				// STATE, PROGRESS, EVIDENCE, EVENT stay out of imported advisory notes.
				continue
			}

			if blk.SigHex != "" || blk.KV["sig"] != "" {
				res.StrippedSigs++
			}
			delete(blk.KV, "sig")
			delete(blk.KV, "pub")
			delete(blk.KV, "handoff_seq")
			delete(blk.KV, "expires")
			blk.SigHex = ""
			blk.PubHintHex = ""

			if blk.Kind == "BOUNDARY" {
				never := normText(blk.KV["never"])
				slug := strings.ToLower(strings.Trim(reSlugClean.ReplaceAllString(never, "_"), "_"))
				if len(slug) > 40 {
					slug = slug[:40]
				}
				if slug == "" {
					slug = "boundary"
				}
				converted, _ := core.ParseProvenanceBlock(fmt.Sprintf("::FACT{key:imported_boundary_%s|value:%s|conf:tentative}", slug, never))
				blk = converted
				res.ConvertedAdvisory++
			}

			id := blk.BlockIdentityKey()
			if seen[id] {
				res.DroppedDuplicates++
				continue
			}
			seen[id] = true

			blk.KV["by"] = "imported"
			blk.KV["from"] = srcClean
			blk.KV["last"] = dateStr
			if blk.Kind == "FACT" || blk.Kind == "LESSON" || blk.Kind == "GENE" || blk.Kind == "EXCLUDE" {
				blk.KV["conf"] = "tentative"
			}
			keptLines = append(keptLines, core.FormatProvenanceBlock(blk))
			res.KeptBlocks++

			for _, bodyLine := range db.BodyLines {
				if blk.Kind == "GENE" {
					head, tkv := splitTraitLine(bodyLine)
					delete(tkv, "sig")
					if strings.HasPrefix(head, "A:") {
						ante, cons, _ := strings.Cut(strings.TrimSpace(head[2:]), "⇒")
						head = "T:avoid_" + strings.TrimSpace(ante)
						if strings.TrimSpace(cons) != "" {
							head += "_which_leads_to_" + strings.TrimSpace(cons)
						}
						res.ConvertedAdvisory++
					}
					tkv["by"] = "imported"
					tkv["last"] = dateStr
					keptLines = append(keptLines, fmt.Sprintf("  %s|by:%s|last:%s", head, tkv["by"], tkv["last"]))
				} else {
					keptLines = append(keptLines, bodyLine)
				}
			}
		}
	}

	relPath := fmt.Sprintf("memory/imports/%s-%s.md", srcClean, dateStr)
	fm := fmt.Sprintf("---\ntype: reference\nname: import-%s-%s\ndescription: Quarantined import from %s on %s (by:imported, conf:tentative, zero boundary authority)\nstatus: draft\n---\n\n", srcClean, dateStr, srcClean, dateStr)
	res.RelPath = relPath
	res.Markdown = fm + strings.Join(keptLines, "\n") + "\n"
	res.IndexLine = fmt.Sprintf("- [import %s %s](imports/%s-%s.md) — %d quarantined block(s), by:imported, zero boundary authority\n",
		srcClean, dateStr, srcClean, dateStr, res.KeptBlocks)
	return res, nil
}

// ExcludePromotion summarizes promoting an `::EXCLUDE{<id>|...|left:<val>}` block to an owner-confirmed `::FACT`
// while keeping the `::EXCLUDE` line intact as the auditable elimination trail (Mem-Forever v3.2).
type ExcludePromotion struct {
	ExcludeID        string `json:"excludeId"`
	LeftValue        string `json:"leftValue"`
	OpenGap          bool   `json:"openGap"`
	ExcludeLineIndex int    `json:"excludeLineIndex"` // 0-based line in UpdatedMarkdown
	FactLineIndex    int    `json:"factLineIndex"`    // 0-based line in UpdatedMarkdown (-1 when left == "none")
	ExcludeRaw       string `json:"excludeRaw"`
	FactRaw          string `json:"factRaw,omitempty"`
	UpdatedMarkdown  string `json:"updatedMarkdown"`
}

// PromoteExcludeToFact locates `::EXCLUDE{<excludeID>|...}` in markdownText, marks the `::EXCLUDE` block
// `conf:confirmed`, and (when `left` is present and not `"none"`) inserts a `::FACT{key:<id>|value:<left>|...}`
// line immediately underneath it so callers can optionally BRC-100-sign both lines before committing.
func PromoteExcludeToFact(markdownText, excludeID, dateStr string) (*ExcludePromotion, error) {
	wantID := strings.TrimSpace(excludeID)
	if wantID == "" {
		return nil, fmt.Errorf("ilang: excludeID is required")
	}
	if strings.TrimSpace(dateStr) == "" {
		dateStr = time.Now().UTC().Format("2006-01-02")
	}
	nl := "\n"
	if strings.Contains(markdownText, "\r\n") {
		nl = "\r\n"
	}
	norm := strings.ReplaceAll(markdownText, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	blocks := ParseDocumentBlocks(norm)

	for _, db := range blocks {
		if db.Parsed.Kind != "EXCLUDE" {
			continue
		}
		eid := strings.TrimSpace(db.Parsed.Entity)
		if eid == "" {
			eid = strings.TrimSpace(db.Parsed.KV["id"])
		}
		if !strings.EqualFold(eid, wantID) {
			continue
		}
		db.Parsed.KV["conf"] = "confirmed"
		db.Parsed.KV["last"] = dateStr
		updatedExclude := core.FormatProvenanceBlock(db.Parsed)
		lines[db.StartLine] = updatedExclude

		left := strings.TrimSpace(db.Parsed.KV["left"])
		openGap := left == "" || strings.EqualFold(left, "none")
		res := &ExcludePromotion{
			ExcludeID:        eid,
			LeftValue:        left,
			OpenGap:          openGap,
			ExcludeLineIndex: db.StartLine,
			FactLineIndex:    -1,
			ExcludeRaw:       updatedExclude,
		}
		if !openGap {
			factLine := fmt.Sprintf("::FACT{key:%s|value:%s|why:%s|used_by:none|conf:confirmed|by:owner_confirmed|last:%s}",
				eid, left, eid, dateStr)
			if parsedFact, err := core.ParseProvenanceBlock(factLine); err == nil {
				factLine = core.FormatProvenanceBlock(parsedFact)
			}
			insertAt := db.StartLine + 1
			outLines := make([]string, 0, len(lines)+1)
			outLines = append(outLines, lines[:insertAt]...)
			outLines = append(outLines, factLine)
			outLines = append(outLines, lines[insertAt:]...)
			lines = outLines
			res.FactLineIndex = insertAt
			res.FactRaw = factLine
		}
		res.UpdatedMarkdown = strings.Join(lines, nl)
		return res, nil
	}
	return nil, fmt.Errorf("ilang: ::EXCLUDE block %q not found", wantID)
}

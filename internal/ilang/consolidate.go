package ilang

import (
	"hash/fnv"
	"math"
	"math/bits"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

// DefaultConsolidateThreshold is the default Jaccard shingle similarity floor for near-duplicate detection.
const DefaultConsolidateThreshold = 0.80

var (
	reConsolidateWiki = regexp.MustCompile(`(!?)\[\[([^\[\]\r\n]+)\]\]`)
	reConsolidateSlug = regexp.MustCompile(`[^a-z0-9/]+`)
)

// ConsolidateOpts configures a 100% deterministic, zero-LLM brain consolidation check.
type ConsolidateOpts struct {
	Space               string
	OwnerPubHex         string
	Files               map[string]string // POSIX relPath -> Markdown content
	KnownDoors          map[string]bool
	SimilarityThreshold float64
	Now                 time.Time
}

// DuplicatePair reports two notes with exact or high shingle similarity.
type DuplicatePair struct {
	FileA          string  `json:"fileA"`
	FileB          string  `json:"fileB"`
	Similarity     float64 `json:"similarity"`
	SimHashHamming int     `json:"simHashHamming"`
	Kind           string  `json:"kind"` // exact_duplicate | near_duplicate
}

// FactConflictEntry is one competing declaration in a FactConflict.
type FactConflictEntry struct {
	File  string `json:"file"`
	Line  int    `json:"line"` // 1-based
	Value string `json:"value"`
	By    string `json:"by,omitempty"`
	Conf  string `json:"conf,omitempty"`
	Raw   string `json:"raw"`
}

// FactConflict reports an active key (::FACT, ::DECIDE, ::STATE) defined with conflicting values.
type FactConflict struct {
	Key     string              `json:"key"`
	Kind    string              `json:"kind"`
	Entries []FactConflictEntry `json:"entries"`
}

// BrokenWikiLink reports an unresolved `[[Target]]` reference outside code fences and `[!LOCK]` blocks.
type BrokenWikiLink struct {
	File   string `json:"file"`
	Line   int    `json:"line"` // 1-based
	Target string `json:"target"`
}

// ConsolidateReport aggregates zero-LLM duplicate clustering, fact contradiction checks, broken wikilinks, and TTL hygiene.
type ConsolidateReport struct {
	OK                  bool             `json:"ok"`
	FilesScanned        int              `json:"filesScanned"`
	SimilarityThreshold float64          `json:"similarityThreshold"`
	Duplicates          []DuplicatePair  `json:"duplicates,omitempty"`
	Conflicts           []FactConflict   `json:"conflicts,omitempty"`
	BrokenWikiLinks     []BrokenWikiLink `json:"brokenWikiLinks,omitempty"`
	Hygiene             *HygieneReport   `json:"hygiene,omitempty"`
}

func normalizeLinkKey(raw string) string {
	s := strings.TrimSpace(filepath.ToSlash(raw))
	if s == "" {
		return ""
	}
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.IndexByte(s, '|'); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimPrefix(strings.TrimSpace(s), "./")
	s = strings.TrimPrefix(s, "/")
	low := strings.ToLower(s)
	low = strings.TrimSuffix(low, ".md")
	low = strings.TrimSuffix(low, ".markdown")
	low = strings.ReplaceAll(low, "_", "-")
	low = strings.ReplaceAll(low, " ", "-")
	low = reConsolidateSlug.ReplaceAllString(low, "-")
	low = strings.Trim(low, "-/")
	for strings.Contains(low, "--") {
		low = strings.ReplaceAll(low, "--", "-")
	}
	return low
}

func normalizeStemKey(raw string) string {
	k := normalizeLinkKey(raw)
	if idx := strings.LastIndexByte(k, '/'); idx >= 0 {
		return strings.Trim(k[idx+1:], "-")
	}
	return k
}

type consolidateDoc struct {
	path     string
	words    []string
	shingles map[uint64]struct{}
	simHash  uint64
}

func fnv64a(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}

func extractSafeProseAndAliases(raw string) (safeLines []numberedLine, aliases []string) {
	norm := strings.ReplaceAll(strings.TrimPrefix(raw, "\xef\xbb\xbf"), "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	startIdx := 0
	if len(lines) >= 3 && strings.TrimSpace(lines[0]) == "---" {
		inAliases := false
		for i := 1; i < len(lines); i++ {
			t := strings.TrimSpace(lines[i])
			if t == "---" {
				startIdx = i + 1
				break
			}
			if strings.HasPrefix(t, "- ") && inAliases {
				a := strings.Trim(strings.TrimSpace(t[2:]), `"'`)
				if a != "" {
					aliases = append(aliases, a)
				}
				continue
			}
			k, v, ok := strings.Cut(t, ":")
			if !ok {
				inAliases = false
				continue
			}
			kl := strings.ToLower(strings.TrimSpace(k))
			if kl == "alias" || kl == "aliases" {
				val := strings.TrimSpace(v)
				if val == "" {
					inAliases = true
					continue
				}
				inAliases = false
				val = strings.TrimPrefix(strings.TrimSuffix(val, "]"), "[")
				for part := range strings.SplitSeq(val, ",") {
					a := strings.Trim(strings.TrimSpace(part), `"'`)
					if a != "" {
						aliases = append(aliases, a)
					}
				}
			} else {
				inAliases = false
			}
		}
	}

	inFence := false
	fenceMarker := ""
	inLock := false
	for i := startIdx; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			marker := trimmed[:3]
			if !inFence {
				inFence = true
				fenceMarker = marker
			} else if marker == fenceMarker {
				inFence = false
				fenceMarker = ""
			}
			continue
		}
		if inFence {
			continue
		}
		if after, ok := strings.CutPrefix(trimmed, ">"); ok {
			inner := strings.ToUpper(strings.TrimSpace(after))
			if strings.HasPrefix(inner, "[!LOCK]") || strings.HasPrefix(inner, "[!LOCK ") ||
				strings.HasPrefix(inner, "[!LOCKED]") || strings.HasPrefix(inner, "[!LOCKED ") {
				inLock = true
				continue
			}
			if inLock {
				continue
			}
		} else if inLock {
			inLock = false
		}
		if strings.HasPrefix(trimmed, "# ") {
			aliases = append(aliases, strings.TrimSpace(trimmed[2:]))
		}
		safeLines = append(safeLines, numberedLine{lineNo: i + 1, text: line})
	}
	return safeLines, aliases
}

type numberedLine struct {
	lineNo int
	text   string
}

func buildConsolidateDoc(relPath string, safeLines []numberedLine) (consolidateDoc, bool) {
	var words []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			w := strings.ToLower(cur.String())
			if len(w) >= 2 {
				words = append(words, w)
			}
			cur.Reset()
		}
	}
	for _, nl := range safeLines {
		t := strings.TrimSpace(nl.text)
		if t == "" || strings.HasPrefix(t, "::") || strings.HasPrefix(t, "#") {
			continue
		}
		// Strip inline [[wikilink]] navigation lines like "See [[...]]" only? Keep prose words, strip [[...]] brackets.
		cleanLine := reConsolidateWiki.ReplaceAllString(t, " ")
		for _, r := range cleanLine {
			if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
				cur.WriteRune(r)
			} else {
				flush()
			}
		}
		flush()
	}
	// Require at least 6 content words so tiny titles or stubs do not produce spurious duplicate alerts.
	if len(words) < 6 {
		return consolidateDoc{}, false
	}
	shingles := make(map[uint64]struct{}, len(words))
	var weights [64]int
	if len(words) >= 3 {
		for i := 0; i+2 < len(words); i++ {
			h := fnv64a(words[i] + " " + words[i+1] + " " + words[i+2])
			if _, seen := shingles[h]; !seen {
				shingles[h] = struct{}{}
				for b := range 64 {
					if (h>>uint(b))&1 == 1 {
						weights[b]++
					} else {
						weights[b]--
					}
				}
			}
		}
	} else {
		for _, w := range words {
			h := fnv64a(w)
			shingles[h] = struct{}{}
		}
	}
	var sim uint64
	for b := range 64 {
		if weights[b] > 0 {
			sim |= 1 << uint(b)
		}
	}
	return consolidateDoc{
		path:     relPath,
		words:    words,
		shingles: shingles,
		simHash:  sim,
	}, true
}

func jaccardUint64(a, b map[uint64]struct{}) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	inter := 0
	for k := range a {
		if _, ok := b[k]; ok {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union <= 0 {
		return 0
	}
	return math.Round((float64(inter)/float64(union))*1000) / 1000
}

// ConsolidateMemory executes a 100% deterministic, zero-LLM consolidation audit over Markdown files:
// 1. Exact & near-duplicate note clustering (64-bit SimHash + 3-gram Jaccard).
// 2. Conflicting active ::FACT / ::DECIDE / ::STATE values for identical keys.
// 3. Unresolved [[WikiLink]] targets.
// 4. Non-owner 30d/90d TTL decay, stale_after expiration, and broken constant edges via ScanBrainHygiene.
func ConsolidateBrain(opts ConsolidateOpts) *ConsolidateReport {
	thresh := opts.SimilarityThreshold
	if thresh <= 0 || thresh > 1 {
		thresh = DefaultConsolidateThreshold
	}

	var paths []string
	for p := range opts.Files {
		norm := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(p)), "./")
		if norm != "" && strings.HasSuffix(strings.ToLower(norm), ".md") {
			paths = append(paths, norm)
		}
	}
	sort.Strings(paths)

	knownTargets := make(map[string]bool, len(paths)*3)
	excludedKeys := make(map[string]bool)
	docLines := make(map[string][]numberedLine, len(paths))
	var docs []consolidateDoc

	type factCandidate struct {
		kind  string
		normK string
		rawK  string
		normV string
		entry FactConflictEntry
	}
	var allCandidates []factCandidate

	for _, rel := range paths {
		raw := opts.Files[rel]
		if raw == "" {
			raw = opts.Files["./"+rel]
		}
		if np := normalizeLinkKey(rel); np != "" {
			knownTargets[np] = true
		}
		if ns := normalizeStemKey(rel); ns != "" {
			knownTargets[ns] = true
		}

		safeLines, aliases := extractSafeProseAndAliases(raw)
		docLines[rel] = safeLines
		for _, a := range aliases {
			if na := normalizeStemKey(a); na != "" {
				knownTargets[na] = true
			}
		}
		if cd, ok := buildConsolidateDoc(rel, safeLines); ok {
			docs = append(docs, cd)
		}

		// Parse iLang declarations for excluded keys, target aliases, and fact/decision conflicts.
		blocks := ParseDocumentBlocks(raw)
		for _, db := range blocks {
			k := db.Parsed.Kind
			kv := db.Parsed.KV
			switch k {
			case "EXCLUDE":
				for _, cand := range []string{db.Parsed.Entity, kv["id"], kv["out"], kv["key"]} {
					for _, part := range reEdgeSplit.Split(strings.TrimSpace(cand), -1) {
						nk := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(part), "@"))
						if nk != "" {
							excludedKeys[nk] = true
						}
					}
				}
			case "FACT", "DECIDE", "STATE":
				if strings.EqualFold(strings.TrimSpace(kv["status"]), "superseded") ||
					strings.TrimSpace(kv["superseded_by"]) != "" ||
					strings.TrimSpace(kv["supersedes"]) != "" && strings.EqualFold(strings.TrimSpace(kv["active"]), "false") {
					continue
				}
				rawKey := strings.TrimSpace(kv["key"])
				if rawKey == "" {
					rawKey = strings.TrimPrefix(strings.TrimSpace(db.Parsed.Entity), "@")
				}
				if rawKey == "" {
					rawKey = strings.TrimSpace(kv["id"])
				}
				if rawKey == "" {
					continue
				}
				if nkTarget := normalizeStemKey(rawKey); nkTarget != "" {
					knownTargets[nkTarget] = true
				}
				val := strings.TrimSpace(kv["value"])
				if val == "" {
					val = strings.TrimSpace(kv["choice"])
				}
				if val == "" {
					val = strings.TrimSpace(kv["val"])
				}
				if val == "" {
					continue
				}
				normK := strings.ToLower(strings.TrimSpace(rawKey))
				normV := strings.ToLower(strings.Join(strings.Fields(val), " "))
				allCandidates = append(allCandidates, factCandidate{
					kind:  k,
					normK: k + ":" + normK,
					rawK:  rawKey,
					normV: normV,
					entry: FactConflictEntry{
						File:  rel,
						Line:  db.StartLine + 1,
						Value: val,
						By:    strings.TrimSpace(kv["by"]),
						Conf:  strings.TrimSpace(kv["conf"]),
						Raw:   db.Parsed.Raw,
					},
				})
			}
		}
	}

	// 1. Pairwise duplicate detection over active prose documents.
	var dups []DuplicatePair
	for i := 0; i < len(docs); i++ {
		for j := i + 1; j < len(docs); j++ {
			sim := jaccardUint64(docs[i].shingles, docs[j].shingles)
			if sim < thresh {
				continue
			}
			ham := bits.OnesCount64(docs[i].simHash ^ docs[j].simHash)
			kind := "near_duplicate"
			if sim >= 0.999 && strings.Join(docs[i].words, " ") == strings.Join(docs[j].words, " ") {
				kind = "exact_duplicate"
				sim = 1.0
			}
			dups = append(dups, DuplicatePair{
				FileA:          docs[i].path,
				FileB:          docs[j].path,
				Similarity:     sim,
				SimHashHamming: ham,
				Kind:           kind,
			})
		}
	}
	sort.Slice(dups, func(i, j int) bool {
		if dups[i].Similarity != dups[j].Similarity {
			return dups[i].Similarity > dups[j].Similarity
		}
		if dups[i].FileA != dups[j].FileA {
			return dups[i].FileA < dups[j].FileA
		}
		return dups[i].FileB < dups[j].FileB
	})

	// 2. Conflicting active ::FACT / ::DECIDE / ::STATE detection.
	type conflictGroup struct {
		kind    string
		rawKey  string
		values  map[string]bool
		entries []FactConflictEntry
	}
	groups := make(map[string]*conflictGroup)
	var groupOrder []string
	for _, c := range allCandidates {
		shortKey := strings.ToLower(strings.TrimSpace(c.rawK))
		if excludedKeys[shortKey] {
			continue
		}
		g, ok := groups[c.normK]
		if !ok {
			g = &conflictGroup{kind: c.kind, rawKey: c.rawK, values: make(map[string]bool)}
			groups[c.normK] = g
			groupOrder = append(groupOrder, c.normK)
		}
		g.values[c.normV] = true
		g.entries = append(g.entries, c.entry)
	}
	var conflicts []FactConflict
	for _, gk := range groupOrder {
		g := groups[gk]
		if len(g.values) > 1 {
			conflicts = append(conflicts, FactConflict{
				Key:     g.rawKey,
				Kind:    g.kind,
				Entries: g.entries,
			})
		}
	}

	// 3. Unresolved [[WikiLink]] check outside fences and [!LOCK] blocks.
	var broken []BrokenWikiLink
	for _, rel := range paths {
		for _, nl := range docLines[rel] {
			for _, m := range reConsolidateWiki.FindAllStringSubmatch(nl.text, -1) {
				inner := strings.TrimSpace(m[2])
				target, _, _ := strings.Cut(inner, "|")
				target, _, _ = strings.Cut(target, "#")
				target = strings.TrimSpace(target)
				if target == "" {
					continue
				}
				ext := strings.ToLower(path.Ext(target))
				if ext != "" && ext != ".md" && ext != ".markdown" {
					continue
				}
				nk := normalizeLinkKey(target)
				ns := normalizeStemKey(target)
				if nk == "" || knownTargets[nk] || knownTargets[ns] {
					continue
				}
				broken = append(broken, BrokenWikiLink{
					File:   rel,
					Line:   nl.lineNo,
					Target: target,
				})
			}
		}
	}

	// 4. Existing deterministic TTL decay, stale_after, and constant-edge hygiene audit.
	hyg := ScanBrainHygiene(ScanHygieneOpts{
		Space:       opts.Space,
		OwnerPubHex: opts.OwnerPubHex,
		Files:       opts.Files,
		KnownDoors:  opts.KnownDoors,
		Now:         opts.Now,
	})

	ok := len(dups) == 0 && len(conflicts) == 0 && len(broken) == 0 && !hyg.HasIssues()
	return &ConsolidateReport{
		OK:                  ok,
		FilesScanned:        len(paths),
		SimilarityThreshold: thresh,
		Duplicates:          dups,
		Conflicts:           conflicts,
		BrokenWikiLinks:     broken,
		Hygiene:             hyg,
	}
}

// Package shingle implements pure, deterministic, zero-weight FNV-64a concept/shingle projection
// and content-addressed manifold versioning (arXiv:2506.13246v1 §2).
package shingle

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"math"
	"sort"
	"strings"
	"sync"
	"unicode"
)

const (
	// Dim is the fixed quantized int8 projection dimensionality.
	Dim = 256
	// AlgorithmID identifies the projection algorithm hashed into ManifoldVersion.
	AlgorithmID = "fnv64a-shingle-256-v1"
)

// StopSymbolTokens are boilerplate tokens excluded from symbol anchors and shingle vectors.
var StopSymbolTokens = map[string]bool{
	"http": true, "https": true, "json": true, "true": true, "false": true, "null": true,
	"none": true, "todo": true, "note": true, "lock": true, "locked": true, "file": true,
	"string": true, "error": true, "context": true, "background": true,
}

// EnglishQueryStopWords are low-information English query words excluded from deterministic lexical scoring.
var EnglishQueryStopWords = map[string]bool{
	"why": true, "how": true, "what": true, "when": true, "where": true, "who": true, "which": true,
	"are": true, "was": true, "were": true, "been": true, "being": true, "have": true, "has": true, "had": true,
	"does": true, "did": true, "doing": true, "can": true, "could": true, "would": true, "should": true,
	"get": true, "gets": true, "getting": true, "got": true, "there": true, "here": true, "this": true, "that": true,
	"these": true, "those": true, "with": true, "from": true, "into": true, "about": true, "any": true,
	"the": true, "and": true, "for": true, "not": true, "but": true, "you": true, "our": true, "please": true,
	"check": true,
}

var (
	manifoldVerOnce sync.Once
	manifoldVerHex  string
)

// ManifoldVersion returns the deterministic SHA-256 content version (16-byte / 32-hex prefix)
// of AlgorithmID, Dim, StopSymbolTokens, and every registered concept cluster (engineering + everyday).
func ManifoldVersion() string {
	ensureClusters()
	manifoldVerOnce.Do(func() {
		h := sha256.New()
		fmt.Fprintf(h, "alg=%s\ndim=%d\n", AlgorithmID, Dim)

		clusters := make([]conceptCluster, len(allConceptClusters))
		copy(clusters, allConceptClusters)
		sort.Slice(clusters, func(i, j int) bool { return clusters[i].id < clusters[j].id })
		for _, cl := range clusters {
			terms := append([]string(nil), cl.terms...)
			sort.Strings(terms)
			fmt.Fprintf(h, "cluster=%s:%s\n", cl.id, strings.Join(terms, ","))
		}

		stops := make([]string, 0, len(StopSymbolTokens))
		for k, v := range StopSymbolTokens {
			if v {
				stops = append(stops, k)
			}
		}
		sort.Strings(stops)
		fmt.Fprintf(h, "stops=%s\n", strings.Join(stops, ","))

		sum := h.Sum(nil)
		manifoldVerHex = hex.EncodeToString(sum[:16])
	})
	return manifoldVerHex
}

// SplitCodeIdentifier splits CamelCase, PascalCase, snake_case, kebab-case, and dotted identifiers
// into lowercase semantic sub-tokens (e.g. "HandleWebhook" -> ["handle", "webhook"]).
func SplitCodeIdentifier(ident string) []string {
	var parts []string
	var cur strings.Builder
	runes := []rune(ident)
	flush := func() {
		if cur.Len() > 0 {
			s := strings.ToLower(cur.String())
			if len(s) >= 2 {
				parts = append(parts, s)
			}
			cur.Reset()
		}
	}
	for i, r := range runes {
		if r == '_' || r == '-' || r == '.' || r == '/' || r == ':' || (!unicode.IsLetter(r) && !unicode.IsDigit(r)) {
			flush()
			continue
		}
		if i > 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			nextLow := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLow) {
				flush()
			}
		}
		cur.WriteRune(r)
	}
	flush()
	return parts
}

// SimpleEnglishStem performs fast suffix normalization aligned with Porter FTS5.
func SimpleEnglishStem(word string) string {
	w := strings.ToLower(strings.TrimSpace(word))
	if len(w) <= 3 {
		return w
	}
	for _, suf := range []string{"ication", "ization", "fulness", "ousness", "iveness", "ational", "rencies", "ency", "ancy"} {
		if len(w) > len(suf)+2 && strings.HasSuffix(w, suf) {
			return w[:len(w)-len(suf)]
		}
	}
	switch {
	case strings.HasSuffix(w, "ies") && len(w) > 4:
		w = w[:len(w)-3] + "y"
	case strings.HasSuffix(w, "es") && len(w) > 4 && (strings.HasSuffix(w, "ches") || strings.HasSuffix(w, "shes") || strings.HasSuffix(w, "sses") || strings.HasSuffix(w, "xes")):
		w = w[:len(w)-2]
	case strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") && len(w) > 3:
		w = w[:len(w)-1]
	}
	for _, suf := range []string{"ing", "ated", "ted", "ed", "tion", "sion", "ment", "ness", "able", "ible", "ly"} {
		if len(w) > len(suf)+2 && strings.HasSuffix(w, suf) {
			w = w[:len(w)-len(suf)]
			break
		}
	}
	if len(w) > 3 && w[len(w)-1] == w[len(w)-2] {
		switch w[len(w)-1] {
		case 'b', 'd', 'g', 'm', 'n', 'p', 'r', 't':
			w = w[:len(w)-1]
		}
	}
	return w
}

// TokenizeForConcepts extracts lowercase tokens and CamelCase/snake_case sub-identifiers.
func TokenizeForConcepts(text string) []string {
	var rawTokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			raw := cur.String()
			cur.Reset()
			low := strings.ToLower(raw)
			if len(low) >= 2 {
				rawTokens = append(rawTokens, low)
			}
			for _, sub := range SplitCodeIdentifier(raw) {
				if sub != low && len(sub) >= 2 {
					rawTokens = append(rawTokens, sub)
				}
			}
		}
	}
	for _, r := range text {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return rawTokens
}

// ExpandEngineeringConcepts identifies concept clusters activated by rawQuery and returns
// active cluster IDs plus per-cluster FTS5 expansion term groups excluding literal query stems.
func ExpandEngineeringConcepts(rawQuery string) (clusterIDs []string, clusterTermGroups [][]string) {
	ensureClusters()
	tokens := TokenizeForConcepts(rawQuery)
	if len(tokens) == 0 {
		return nil, nil
	}
	queryStems := make(map[string]bool, len(tokens)*2)
	hitClusters := make(map[int]int)
	seenClusters := make([]int, 0, 4)
	for _, tok := range tokens {
		st := SimpleEnglishStem(tok)
		queryStems[tok] = true
		if st != "" {
			queryStems[st] = true
		}
		matched := termToClusterIndices[tok]
		if len(matched) == 0 {
			matched = termToClusterIndices[st]
		}
		for _, ci := range matched {
			if hitClusters[ci] == 0 {
				seenClusters = append(seenClusters, ci)
			}
			hitClusters[ci]++
		}
	}
	if len(seenClusters) == 0 {
		return nil, nil
	}
	sort.SliceStable(seenClusters, func(i, j int) bool {
		return hitClusters[seenClusters[i]] > hitClusters[seenClusters[j]]
	})
	if len(seenClusters) > 4 {
		seenClusters = seenClusters[:4]
	}
	for _, ci := range seenClusters {
		cl := allConceptClusters[ci]
		clusterIDs = append(clusterIDs, cl.id)
		group := make([]string, 0, len(cl.terms))
		seenStem := make(map[string]bool)
		for _, t := range cl.terms {
			st := SimpleEnglishStem(t)
			if len(st) < 3 {
				st = t
			}
			if seenStem[st] || queryStems[st] || queryStems[t] {
				continue
			}
			seenStem[st] = true
			group = append(group, st)
			if len(group) >= 14 {
				break
			}
		}
		if len(group) > 0 {
			clusterTermGroups = append(clusterTermGroups, group)
		}
	}
	return clusterIDs, clusterTermGroups
}

func addSignedFeature(acc *[Dim]float64, feat string, weight float64) {
	h := fnv.New64a()
	_, _ = h.Write([]byte(feat))
	sum := h.Sum64()
	idx := int(sum & (Dim - 1))
	sign := 1.0
	if (sum>>63)&1 == 1 {
		sign = -1.0
	}
	acc[idx] += sign * weight

	idx2 := int((sum >> 16) & (Dim - 1))
	sign2 := 1.0
	if (sum>>62)&1 == 1 {
		sign2 = -1.0
	}
	acc[idx2] += sign2 * (weight * 0.5)
}

// ComputeVec computes a 256-byte quantized int8 L2-normalized feature vector over pre-sanitized text.
// Callers MUST strip inline Vault `[!LOCK]` callouts before passing text.
func ComputeVec(safeText string) []byte {
	tokens := TokenizeForConcepts(safeText)
	if len(tokens) == 0 {
		return nil
	}
	var acc [Dim]float64
	seenTok := make(map[string]int, len(tokens))
	for _, tok := range tokens {
		if StopSymbolTokens[tok] || len(tok) < 2 {
			continue
		}
		seenTok[tok]++
		tf := 1.0 / math.Sqrt(float64(seenTok[tok]))
		addSignedFeature(&acc, "w:"+SimpleEnglishStem(tok), 2.0*tf)
		if len(tok) >= 4 {
			limit := min(len(tok)-3, 12)
			for i := range limit {
				addSignedFeature(&acc, "g:"+tok[i:i+4], 0.55*tf)
			}
		}
	}
	clusterIDs, _ := ExpandEngineeringConcepts(safeText)
	for _, cid := range clusterIDs {
		addSignedFeature(&acc, "c:"+cid, 3.8)
	}

	var normSq float64
	for _, v := range acc {
		normSq += v * v
	}
	if normSq < 1e-9 {
		return nil
	}
	invNorm := 127.0 / math.Sqrt(normSq)
	vec := make([]byte, Dim)
	for i, v := range acc {
		q := int(math.Round(v*invNorm)) + 127
		if q > 254 {
			q = 254
		} else if q < 0 {
			q = 0
		}
		vec[i] = byte(q)
	}
	return vec
}

// CosineInt8 computes the clamped non-negative cosine similarity between two quantized int8 vectors.
func CosineInt8(a, b []byte) float64 {
	if len(a) != Dim || len(b) != Dim {
		return 0
	}
	var dot, na, nb int64
	for i := range Dim {
		va := int64(a[i]) - 127
		vb := int64(b[i]) - 127
		dot += va * vb
		na += va * va
		nb += vb * vb
	}
	if dot <= 0 || na == 0 || nb == 0 {
		return 0
	}
	return float64(dot) / math.Sqrt(float64(na)*float64(nb))
}

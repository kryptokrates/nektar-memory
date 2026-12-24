package memindex

import (
	"context"
	"database/sql"
	"hash/fnv"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/kryptokrates/nektar-memory/internal/fragstore"
)

const shingleDim = 256

// HybridQuery configures 3-Signal Reciprocal Rank Fusion (Porter FTS5 + Code/Git Graph + Concept/Shingle Cosine).
type HybridQuery struct {
	Query       string
	Shard       string
	ActiveFiles []string
	CWD         string
	Limit       int
	Explain     bool
}

type conceptCluster struct {
	id    string
	terms []string // lowercase stems/keywords belonging to the same engineering failure/mechanism concept
}

// engineeringConceptClusters maps everyday human symptom descriptions to concrete code/architecture mechanisms.
// Pure deterministic local vocabulary table — zero cloud calls, zero model weights, <50 microseconds per query.
var engineeringConceptClusters = []conceptCluster{
	{id: "billing_payments", terms: []string{"bill", "billed", "billing", "charge", "charged", "charging", "overcharge", "overcharged", "customer", "customers", "invoice", "invoices", "checkout", "payment", "payments", "stripe", "subscription", "refund", "refunds", "payout", "ledger", "price", "cents"}},
	{id: "duplicate_idempotency", terms: []string{"twice", "double", "duplicate", "duplicated", "duplicates", "duplication", "dedup", "dedupe", "deduplicate", "deduplicated", "deduplication", "idempotent", "idempotency", "repeated", "replay", "replayed", "retry", "retries", "retried", "webhook", "webhooks", "nonce"}},
	{id: "deadlock_contention", terms: []string{"hang", "hanging", "hung", "freeze", "freezing", "frozen", "stuck", "unresponsive", "deadlock", "deadlocked", "mutex", "rwmutex", "contention", "busy", "sqlite_busy", "wal", "starvation", "blocking"}},
	{id: "crash_panic_nil", terms: []string{"crash", "crashed", "crashing", "crashes", "segfault", "sigsegv", "abort", "panic", "panics", "panicked", "nil", "null", "nullptr", "undefined", "dereference", "recover", "stacktrace", "indexerror", "typeerror"}},
	{id: "memory_leak_oom", terms: []string{"oom", "killed", "ram", "bloat", "bloated", "growing", "exhausted", "leak", "leaking", "leaked", "memory", "heap", "alloc", "allocation", "goroutine", "goroutines", "gc", "buffer", "unclosed", "pprof"}},
	{id: "race_flaky_concurrency", terms: []string{"flaky", "intermittent", "random", "randomly", "sometimes", "nondeterministic", "heisenbug", "race", "racing", "concurrent", "concurrency", "atomic", "channel", "goroutine", "sync", "waitgroup", "order", "ordering"}},
	{id: "auth_session_401_403", terms: []string{"login", "logout", "logged", "signin", "signout", "kicked", "unauthorized", "forbidden", "401", "403", "denied", "permission", "permissions", "auth", "authentication", "authorize", "jwt", "token", "bearer", "cookie", "cookies", "session", "cors", "samesite", "csrf", "oauth", "rbac", "principal"}},
	{id: "latency_slow_query", terms: []string{"slow", "slower", "sluggish", "lag", "lagging", "bottleneck", "spike", "latency", "p95", "p99", "index", "indexed", "query", "n+1", "cache", "cached", "batch", "pool", "optimize", "optimization", "benchmark", "fts5", "scan"}},
	{id: "network_timeout_tls", terms: []string{"unreachable", "offline", "dropped", "reset", "refused", "econnrefused", "502", "503", "504", "timeout", "timed", "deadline", "dial", "socket", "tls", "certificate", "cert", "dns", "proxy", "keepalive", "backoff"}},
	{id: "ratelimit_throttle", terms: []string{"throttled", "throttle", "throttling", "quota", "429", "burst", "flood", "spam", "ratelimit", "limiter", "backoff", "jitter", "bucket", "circuit", "breaker"}},
	{id: "secret_privacy_redaction", terms: []string{"exposed", "leaked", "leakage", "password", "apikey", "credential", "credentials", "pii", "secret", "secrets", "scrub", "scrubbed", "redact", "redacted", "redaction", "vault", "encrypt", "encrypted", "clka", "door", "doors", "dotenv", "env"}},
	{id: "shell_injection_bypass", terms: []string{"bypass", "bypassed", "injection", "escape", "escaped", "rce", "exploit", "obfuscate", "obfuscated", "sanitize", "canonical", "canonicalize", "ast", "shell", "shellcanon", "gate", "forbid", "policy", "guardrail", "subshell", "eval"}},
	{id: "ssrf_loopback_origin", terms: []string{"ssrf", "cross-site", "cross-origin", "loopback", "localhost", "safehttp", "allowlist", "cidr"}},
	{id: "git_branch_force_history", terms: []string{"overwritten", "diverged", "conflict", "conflicts", "rewritten", "git", "rebase", "merge", "branch", "refspec", "commit", "worktree"}},
	{id: "database_schema_migration", terms: []string{"constraint", "corrupt", "migration", "migrate", "schema", "sqlite", "postgres", "transaction", "upsert", "backfill"}},
	{id: "encoding_json_unicode", terms: []string{"garbled", "mojibake", "malformed", "truncated", "truncation", "utf8", "unicode", "bom", "base64", "marshal", "unmarshal", "cbor"}},
	{id: "path_windows_symlink", terms: []string{"windows", "backslash", "enoent", "eperm", "sandbox", "filepath", "slash", "symlink", "symlinks", "acl", "chmod", "crlf", "tempdir"}},
	{id: "timezone_clock_expiry", terms: []string{"expired", "expiry", "dst", "drift", "stale", "timezone", "utc", "unix", "epoch", "ttl", "clock", "skew", "timestamp"}},
	{id: "crypto_proof_signature", terms: []string{"tamper", "tampered", "forgery", "unverified", "signature", "secp256k1", "ecdsa", "merkle", "sha256", "receipt", "anchor"}},
	{id: "ci_pr_review_workflow", terms: []string{"reviewer", "teammate", "github", "workflow", "ci"}},
}

var termToClusterIndices map[string][]int

func init() {
	termToClusterIndices = make(map[string][]int, 256)
	for ci, cl := range engineeringConceptClusters {
		for _, t := range cl.terms {
			stem := simpleEnglishStem(t)
			addClusterIdx(t, ci)
			if stem != t && len(stem) >= 3 {
				addClusterIdx(stem, ci)
			}
		}
	}
}

func addClusterIdx(key string, ci int) {
	existing := termToClusterIndices[key]
	for _, v := range existing {
		if v == ci {
			return
		}
	}
	termToClusterIndices[key] = append(existing, ci)
}

// stripInlineLockedCallouts strips `> [!LOCK]`, `> [!LOCKED]`, `> [!ONLY-ME]`, `> [!ONLY_ME]`,
// `<!-- nektar:lock -->...<!-- /nektar:lock -->`, `<!-- nektar:only-me -->`, and `[LOCK]...[/LOCK]`
// while preserving fenced code blocks so unlocked code symbols remain searchable and locked secrets never enter indexes.
func stripInlineLockedCallouts(body string) string {
	norm := strings.ReplaceAll(body, "\r\n", "\n")
	if !strings.Contains(norm, "[!") && !strings.Contains(strings.ToUpper(norm), "[LOCK]") &&
		!strings.Contains(strings.ToLower(norm), "nektar:lock") && !strings.Contains(strings.ToLower(norm), "nektar:only-me") {
		return norm
	}
	lines := strings.Split(norm, "\n")
	out := make([]string, 0, len(lines))
	inFence := false
	fenceChar := byte(0)
	inLock := false
	inCommentLock := false
	inBracketLock := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if inLock && !strings.HasPrefix(trimmed, ">") {
			inLock = false
		}
		if !inCommentLock && !inBracketLock && (strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~")) {
			ch := trimmed[0]
			if !inFence {
				inFence = true
				fenceChar = ch
			} else if ch == fenceChar {
				inFence = false
				fenceChar = 0
			}
			out = append(out, line)
			continue
		}
		if inFence {
			out = append(out, line)
			continue
		}
		lower := strings.ToLower(trimmed)
		upper := strings.ToUpper(trimmed)
		if inCommentLock {
			if strings.Contains(lower, "<!-- /nektar:lock -->") || strings.Contains(lower, "<!-- /nektar:only-me -->") {
				inCommentLock = false
			}
			continue
		}
		if inBracketLock {
			if strings.Contains(upper, "[/LOCK]") {
				inBracketLock = false
			}
			continue
		}
		if strings.Contains(lower, "<!-- nektar:lock -->") || strings.Contains(lower, "<!-- nektar:only-me -->") {
			if !strings.Contains(lower, "<!-- /nektar:lock -->") && !strings.Contains(lower, "<!-- /nektar:only-me -->") {
				inCommentLock = true
			}
			continue
		}
		if strings.Contains(upper, "[LOCK]") && !strings.Contains(upper, "[LOCKED") {
			if !strings.Contains(upper, "[/LOCK]") {
				inBracketLock = true
			}
			continue
		}
		if after, ok := strings.CutPrefix(trimmed, ">"); ok {
			inner := strings.ToUpper(strings.TrimSpace(after))
			if strings.HasPrefix(inner, "[!LOCK]") || strings.HasPrefix(inner, "[!LOCK ") ||
				strings.HasPrefix(inner, "[!LOCKED]") || strings.HasPrefix(inner, "[!LOCKED ") ||
				strings.HasPrefix(inner, "[!ONLY-ME]") || strings.HasPrefix(inner, "[!ONLY-ME ") ||
				strings.HasPrefix(inner, "[!ONLY_ME]") || strings.HasPrefix(inner, "[!ONLY_ME ") {
				inLock = true
				continue
			}
			if inLock {
				continue
			}
		} else if inLock {
			inLock = false
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// simpleEnglishStem performs fast, allocation-light suffix normalization aligned with Porter FTS5
// so concept lookup and shingle hashing treat "billed"/"billing"/"bills" and "deduplicated"/"deduplication" identically.
func simpleEnglishStem(word string) string {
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

func tokenizeForConcepts(text string) []string {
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

var englishQueryStopWords = map[string]bool{
	"why": true, "how": true, "what": true, "when": true, "where": true, "who": true, "which": true,
	"are": true, "was": true, "were": true, "been": true, "being": true, "have": true, "has": true, "had": true,
	"does": true, "did": true, "doing": true, "can": true, "could": true, "would": true, "should": true,
	"get": true, "gets": true, "getting": true, "got": true, "there": true, "here": true, "this": true, "that": true,
	"these": true, "those": true, "with": true, "from": true, "into": true, "about": true, "any": true,
	"the": true, "and": true, "for": true, "not": true, "but": true, "you": true, "our": true, "please": true,
	"check": true,
}

func buildMeaningfulFTSQuery(raw string) string {
	var allTokens, contentTokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tok := strings.ToLower(cur.String())
			cur.Reset()
			if len(tok) >= 2 {
				q := `"` + tok + `"*`
				allTokens = append(allTokens, q)
				if !englishQueryStopWords[tok] {
					contentTokens = append(contentTokens, q)
				}
			}
		}
	}
	for _, r := range raw {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	chosen := contentTokens
	if len(chosen) == 0 {
		chosen = allTokens
	}
	if len(chosen) == 0 {
		return ""
	}
	if len(chosen) > 12 {
		chosen = chosen[:12]
	}
	return strings.Join(chosen, " OR ")
}

// ExpandEngineeringConcepts identifies which engineering concept clusters are activated by rawQuery
// and returns the active cluster IDs plus per-cluster FTS5 expansion term groups (excluding literal query stems
// so concept expansion rewards genuine cross-vocabulary bridges rather than double-counting literal query words).
func ExpandEngineeringConcepts(rawQuery string) (clusterIDs []string, clusterTermGroups [][]string) {
	tokens := tokenizeForConcepts(rawQuery)
	if len(tokens) == 0 {
		return nil, nil
	}
	queryStems := make(map[string]bool, len(tokens)*2)
	hitClusters := make(map[int]int)
	seenClusters := make([]int, 0, 4)
	for _, tok := range tokens {
		st := simpleEnglishStem(tok)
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
		cl := engineeringConceptClusters[ci]
		clusterIDs = append(clusterIDs, cl.id)
		group := make([]string, 0, len(cl.terms))
		seenStem := make(map[string]bool)
		for _, t := range cl.terms {
			st := simpleEnglishStem(t)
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

func addSignedFeature(acc *[shingleDim]float64, feat string, weight float64) {
	h := fnv.New64a()
	_, _ = h.Write([]byte(feat))
	sum := h.Sum64()
	idx := int(sum & (shingleDim - 1))
	sign := 1.0
	if (sum>>63)&1 == 1 {
		sign = -1.0
	}
	acc[idx] += sign * weight

	// Second projection tap reduces hash collision variance in 256 dimensions.
	idx2 := int((sum >> 16) & (shingleDim - 1))
	sign2 := 1.0
	if (sum>>62)&1 == 1 {
		sign2 = -1.0
	}
	acc[idx2] += sign2 * (weight * 0.5)
}

// ComputeShingleVec computes a 256-byte quantized int8 L2-normalized feature vector combining
// stemmed tokens, CamelCase/snake_case sub-identifiers, character 4-grams, and engineering concept clusters.
func ComputeShingleVec(text string) []byte {
	safe := stripInlineLockedCallouts(text)
	tokens := tokenizeForConcepts(safe)
	if len(tokens) == 0 {
		return nil
	}
	var acc [shingleDim]float64
	seenTok := make(map[string]int, len(tokens))
	for _, tok := range tokens {
		if stopSymbolTokens[tok] || len(tok) < 2 {
			continue
		}
		seenTok[tok]++
		// Sublinear TF dampening (1 / sqrt(count)) so repeated boilerplate words never drown key symbols.
		tf := 1.0 / math.Sqrt(float64(seenTok[tok]))
		stem := simpleEnglishStem(tok)
		addSignedFeature(&acc, "w:"+stem, 2.0*tf)
		if len(tok) >= 4 {
			limit := min(len(tok)-3, 12)
			for i := range limit {
				addSignedFeature(&acc, "g:"+tok[i:i+4], 0.55*tf)
			}
		}
	}
	clusterIDs, _ := ExpandEngineeringConcepts(safe)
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
	vec := make([]byte, shingleDim)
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

func cosineShingleInt8(a, b []byte) float64 {
	if len(a) != shingleDim || len(b) != shingleDim {
		return 0
	}
	var dot, na, nb int64
	for i := range shingleDim {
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

func indexShinglesTx(ctx context.Context, tx *sql.Tx, shard string, seq int64, relPath, body string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM memory_shingles WHERE shard = ? AND seq = ?`, shard, seq); err != nil {
		return err
	}
	vec := ComputeShingleVec(relPath + "\n" + body)
	if len(vec) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx,
		`INSERT OR REPLACE INTO memory_shingles(shard, seq, path, vec) VALUES (?, ?, ?, ?)`,
		shard, seq, strings.TrimSpace(relPath), vec,
	)
	return err
}

func (idx *Index) queryFTSV2Raw(ctx context.Context, ftsExpr, shard string, limit int) ([]SearchHit, error) {
	if idx == nil || idx.db == nil || strings.TrimSpace(ftsExpr) == "" {
		return nil, nil
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()

	var (
		rows *sql.Rows
		err  error
	)
	if sp := strings.TrimSpace(shard); sp != "" {
		rows, err = rdb.QueryContext(ctx,
			`SELECT shard, seq, path, bm25(memory_docs_fts_v2) AS r
			 FROM memory_docs_fts_v2
			 WHERE memory_docs_fts_v2 MATCH ? AND shard = ?
			 ORDER BY r ASC LIMIT ?`,
			ftsExpr, sp, limit)
	} else {
		rows, err = rdb.QueryContext(ctx,
			`SELECT shard, seq, path, bm25(memory_docs_fts_v2) AS r
			 FROM memory_docs_fts_v2
			 WHERE memory_docs_fts_v2 MATCH ?
			 ORDER BY r ASC LIMIT ?`,
			ftsExpr, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SearchHit
	for rows.Next() {
		var h SearchHit
		if rows.Scan(&h.Shard, &h.Seq, &h.Path, &h.Rank) == nil {
			out = append(out, h)
		}
	}
	return out, rows.Err()
}

// SearchFTSV2 runs Porter-stemmed BM25 full-text search against memory_docs_fts_v2.
func (idx *Index) SearchFTSV2(ctx context.Context, query, shard string, limit int) ([]SearchHit, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}
	return idx.queryFTSV2Raw(ctx, buildMeaningfulFTSQuery(query), shard, limit)
}

func formatFTSGroupOR(terms []string) string {
	parts := make([]string, 0, len(terms))
	for _, t := range terms {
		clean := strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
				return unicode.ToLower(r)
			}
			return -1
		}, t)
		if len(clean) >= 2 {
			parts = append(parts, `"`+clean+`"*`)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "(" + strings.Join(parts, " OR ") + ")"
}

func (idx *Index) searchConceptFTS(ctx context.Context, query, shard string, limit int) (intersectionHits []SearchHit, unionHits []SearchHit) {
	_, groups := ExpandEngineeringConcepts(query)
	if len(groups) == 0 {
		return nil, nil
	}
	var groupExprs []string
	for _, g := range groups {
		if expr := formatFTSGroupOR(g); expr != "" {
			groupExprs = append(groupExprs, expr)
		}
	}
	if len(groupExprs) == 0 {
		return nil, nil
	}

	seenAnd := make(map[string]bool)
	appendAnd := func(hits []SearchHit) {
		for _, h := range hits {
			k := h.Shard + "\x00" + strconv.FormatInt(h.Seq, 10)
			if !seenAnd[k] {
				seenAnd[k] = true
				intersectionHits = append(intersectionHits, h)
			}
		}
	}

	// Multi-cluster intersection: notes satisfying 2+ distinct activated engineering concepts simultaneously!
	if len(groupExprs) >= 2 {
		andExpr := strings.Join(groupExprs[:min(len(groupExprs), 3)], " AND ")
		if hits, err := idx.queryFTSV2Raw(ctx, andExpr, shard, limit); err == nil {
			appendAnd(hits)
		}
		if len(groupExprs) >= 3 && len(intersectionHits) < limit {
			for i := 0; i < 3; i++ {
				for j := i + 1; j < 3; j++ {
					if hits, err := idx.queryFTSV2Raw(ctx, groupExprs[i]+" AND "+groupExprs[j], shard, limit); err == nil {
						appendAnd(hits)
					}
				}
			}
		}
	}
	if len(intersectionHits) > limit {
		intersectionHits = intersectionHits[:limit]
	}

	orExpr := strings.Join(groupExprs, " OR ")
	if hits, err := idx.queryFTSV2Raw(ctx, orExpr, shard, limit); err == nil {
		unionHits = hits
	}
	return intersectionHits, unionHits
}

func (idx *Index) searchShingleCosine(ctx context.Context, query, shard string, limit int) ([]SearchHit, error) {
	if idx == nil || idx.db == nil {
		return nil, nil
	}
	qVec := ComputeShingleVec(query)
	if len(qVec) == 0 {
		return nil, nil
	}

	rdb, unlock := idx.db.ReadConn()
	defer unlock()

	var (
		rows *sql.Rows
		err  error
	)
	if sp := strings.TrimSpace(shard); sp != "" {
		rows, err = rdb.QueryContext(ctx,
			`SELECT shard, seq, path, vec FROM memory_shingles WHERE shard = ? ORDER BY seq DESC LIMIT 4000`, sp)
	} else {
		rows, err = rdb.QueryContext(ctx,
			`SELECT shard, seq, path, vec FROM memory_shingles ORDER BY seq DESC LIMIT 4000`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var hits []SearchHit
	for rows.Next() {
		var sh, p string
		var seq int64
		var vec []byte
		if rows.Scan(&sh, &seq, &p, &vec) != nil {
			continue
		}
		cos := cosineShingleInt8(qVec, vec)
		if cos >= 0.28 {
			hits = append(hits, SearchHit{
				Shard: sh,
				Seq:   seq,
				Path:  p,
				Rank:  -cos,
			})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Rank != hits[j].Rank {
			return hits[i].Rank < hits[j].Rank
		}
		return hits[i].Seq > hits[j].Seq
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	return hits, nil
}

type hybridFusedDoc struct {
	shard   string
	seq     int64
	path    string
	score   float64
	signals []HybridSignal
}

func (idx *Index) collectHybridFusedDocs(ctx context.Context, q HybridQuery, wsFiles []string, candLimit int) map[string]*hybridFusedDoc {
	const rrfK = 60.0
	docs := make(map[string]*hybridFusedDoc)
	fuse := func(hits []SearchHit, weight float64, kind, fallbackDetail string) {
		for rankIdx, h := range hits {
			key := h.Shard + "\x00" + strconv.FormatInt(h.Seq, 10)
			d, ok := docs[key]
			if !ok {
				d = &hybridFusedDoc{shard: h.Shard, seq: h.Seq, path: h.Path}
				docs[key] = d
			} else if d.path == "" && h.Path != "" {
				d.path = h.Path
			}
			contrib := weight / (rrfK + float64(rankIdx+1))
			d.score += contrib
			det := h.Detail
			if det == "" {
				det = fallbackDetail
			}
			d.signals = append(d.signals, HybridSignal{Kind: kind, Detail: det, Score: contrib})
		}
	}

	queryText := strings.TrimSpace(q.Query)
	if queryText != "" {
		if lexHits, err := idx.SearchFTSV2(ctx, queryText, q.Shard, candLimit); err == nil {
			fuse(lexHits, 1.20, "bm25", "")
		}
		cIDs, _ := ExpandEngineeringConcepts(queryText)
		cLabel := strings.Join(cIDs, ",")
		andHits, orHits := idx.searchConceptFTS(ctx, queryText, q.Shard, candLimit)
		fuse(andHits, 1.45, "concept_and", cLabel)
		fuse(orHits, 0.85, "concept_or", cLabel)
		if shingleHits, err := idx.searchShingleCosine(ctx, queryText, q.Shard, candLimit); err == nil {
			fuse(shingleHits, 0.95, "shingle_cosine", "")
		}
	}
	if queryText != "" || len(wsFiles) > 0 {
		if codeHits, err := idx.SearchByCodeAnchors(ctx, q.Shard, queryText, wsFiles, candLimit); err == nil && len(codeHits) > 0 {
			codeWeight := 1.15
			if -codeHits[0].Rank >= 2.5 {
				codeWeight = 1.65
			}
			fuse(codeHits, codeWeight, "code_anchor", "")
		}
	}
	return docs
}

// SearchHybridRRF fuses Porter FTS5 BM25, Code/Git anchors, and Concept/Shingle cosine via RRF (k=60).
func (idx *Index) SearchHybridRRF(ctx context.Context, q HybridQuery) ([]SearchHit, error) {
	if idx == nil || idx.db == nil {
		return nil, nil
	}
	limit := min(max(q.Limit, 1), 200)
	if q.Limit <= 0 {
		limit = 20
	}
	candLimit := min(max(limit*3, 24), 120)
	wsFiles := q.ActiveFiles
	if len(wsFiles) == 0 && strings.TrimSpace(q.CWD) != "" {
		wsFiles = InspectGitWorkspaceAnchors(q.CWD)
	}
	docs := idx.collectHybridFusedDocs(ctx, q, wsFiles, candLimit)
	if len(docs) == 0 {
		return nil, nil
	}
	if strings.TrimSpace(q.CWD) != "" && strings.TrimSpace(q.Shard) != "" {
		_ = idx.BindSpaceRepoRoot(ctx, q.Shard, q.CWD)
	}
	out := make([]SearchHit, 0, len(docs))
	for _, d := range docs {
		out = append(out, SearchHit{Shard: d.shard, Seq: d.seq, Path: d.path, Rank: -d.score, Signals: d.signals})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Rank != out[j].Rank {
			return out[i].Rank < out[j].Rank
		}
		return out[i].Seq > out[j].Seq
	})
	checkN := min(len(out), max(limit*2, 16))
	demoted := false
	for i := range checkN {
		fr := idx.EvaluateNoteFreshness(ctx, out[i].Shard, out[i].Seq, 0, q.CWD)
		if fr.Status == FreshnessStale {
			out[i].Rank *= 0.25
			out[i].Signals = append(out[i].Signals, HybridSignal{Kind: "freshness_demotion", Detail: "stale_missing_files", Score: -0.75})
			demoted = true
		}
		if aSeq := fragstore.GetAuthorityConflictSeq(ctx, idx.db, out[i].Shard, out[i].Seq); aSeq > 0 {
			out[i].Rank *= 0.30
			out[i].Signals = append(out[i].Signals, HybridSignal{Kind: "authority_demotion", Detail: "conflicts_authority#" + strconv.FormatInt(aSeq, 10), Score: -0.70})
			demoted = true
		} else if fragstore.IsAuthorityFragment(ctx, idx.db, out[i].Shard, out[i].Seq) {
			out[i].Rank *= 1.35 // Rank is negative; boost Authority Fragments above uncorroborated notes
			demoted = true
		}
	}
	if demoted {
		sort.Slice(out, func(i, j int) bool {
			if out[i].Rank != out[j].Rank {
				return out[i].Rank < out[j].Rank
			}
			return out[i].Seq > out[j].Seq
		})
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

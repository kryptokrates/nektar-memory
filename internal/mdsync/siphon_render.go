package mdsync

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
)

var (
	localVaultBaseURLMu sync.RWMutex
	localVaultBaseURL   = "http://127.0.0.1:18422"
)

// SetLocalVaultBaseURL configures the loopback base URL embedded in human-friendly `[!LOCKED]` stubs
// (e.g. `http://127.0.0.1:18422` on mainnet or `http://127.0.0.1:18432` on testnet).
func SetLocalVaultBaseURL(raw string) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "http://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return
	}
	localVaultBaseURLMu.Lock()
	localVaultBaseURL = trimmed
	localVaultBaseURLMu.Unlock()
}

// LocalVaultBaseURL returns the configured loopback URL for the local Nektar Vault Viewer.
func LocalVaultBaseURL() string {
	localVaultBaseURLMu.RLock()
	defer localVaultBaseURLMu.RUnlock()
	return localVaultBaseURL
}

func extractHTMLCommentOnlyMeBlocks(src []byte, codeSpans []byteSpan, headings []rawHeadingSpan, relPath string, plan *ParsedPlan) {
	pos := 0
	for pos < len(src) {
		openLoc := reHTMLOnlyMeOpen.FindIndex(src[pos:])
		if len(openLoc) != 2 {
			break
		}
		absOpenStart := pos + openLoc[0]
		absOpenEnd := pos + openLoc[1]
		if insideAnySpan(absOpenStart, codeSpans) {
			pos = absOpenEnd
			continue
		}
		closeLoc := reHTMLOnlyMeClose.FindIndex(src[absOpenEnd:])
		if len(closeLoc) != 2 {
			break
		}
		absCloseStart := absOpenEnd + closeLoc[0]
		absCloseEnd := absOpenEnd + closeLoc[1]
		if insideAnySpan(absCloseStart, codeSpans) {
			pos = absCloseEnd
			continue
		}
		blockStart := lineStartOffset(src, absOpenStart)
		blockEnd := lineEndOffset(src, absCloseEnd)
		inner := strings.TrimSpace(string(src[absOpenEnd:absCloseStart]))
		if inner != "" {
			slug := enclosingSectionSlug(headings, blockStart)
			plan.OnlyMeBlocks = append(plan.OnlyMeBlocks, OnlyMeBlock{
				StartByte:   blockStart,
				EndByte:     blockEnd,
				SectionSlug: slug,
				SectionPath: relPath + "#" + slug,
				Plaintext:   inner,
			})
		}
		pos = blockEnd
	}
}

func insideAnySpan(offset int, spans []byteSpan) bool {
	for _, sp := range spans {
		if offset >= sp.start && offset < sp.end {
			return true
		}
	}
	return false
}

func sortOnlyMeBlocks(blocks []OnlyMeBlock) {
	sort.Slice(blocks, func(i, j int) bool {
		return blocks[i].StartByte < blocks[j].StartByte
	})
}

func buildParsedSections(src []byte, relPath string, fmEnd int, headings []rawHeadingSpan, secrets []OnlyMeBlock) []ParsedSection {
	type secBound struct {
		slug    string
		heading string
		level   int
		start   int
		end     int
	}
	var bounds []secBound
	if len(headings) == 0 {
		bounds = append(bounds, secBound{
			slug:  "document",
			level: 1,
			start: fmEnd,
			end:   len(src),
		})
	} else {
		if headings[0].lineStart > fmEnd && strings.TrimSpace(string(src[fmEnd:headings[0].lineStart])) != "" {
			bounds = append(bounds, secBound{
				slug:  "intro",
				level: 0,
				start: fmEnd,
				end:   headings[0].lineStart,
			})
		}
		for i, h := range headings {
			end := len(src)
			if i+1 < len(headings) {
				end = headings[i+1].lineStart
			}
			bounds = append(bounds, secBound{
				slug:    h.slug,
				heading: h.title,
				level:   h.level,
				start:   h.lineStart,
				end:     end,
			})
		}
	}

	out := make([]ParsedSection, 0, len(bounds))
	for _, b := range bounds {
		pub := stripSecretSpansFromRange(src, b.start, b.end, secrets)
		norm := normalizeMarkdownForHash(pub)
		if norm == "" {
			continue
		}
		sum := sha256.Sum256([]byte(norm))
		out = append(out, ParsedSection{
			Slug:       b.slug,
			Path:       relPath + "#" + b.slug,
			Heading:    b.heading,
			Level:      b.level,
			StartByte:  b.start,
			EndByte:    b.end,
			PublicText: strings.TrimSpace(pub),
			Normalized: norm,
			SHA256Hex:  hex.EncodeToString(sum[:]),
		})
	}
	return out
}

func stripSecretSpansFromRange(src []byte, start, end int, secrets []OnlyMeBlock) string {
	var buf bytes.Buffer
	cur := start
	for _, sb := range secrets {
		if sb.EndByte <= cur || sb.StartByte >= end {
			continue
		}
		segEnd := min(sb.StartByte, end)
		if segEnd > cur {
			buf.Write(src[cur:segEnd])
		}
		cur = max(cur, min(sb.EndByte, end))
	}
	if cur < end {
		buf.Write(src[cur:end])
	}
	return buf.String()
}

func normalizeMarkdownForHash(s string) string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	cleaned := make([]string, 0, len(lines))
	inLockedQuote := false
	for _, ln := range lines {
		t := strings.TrimRight(ln, " \t")
		trimmed := strings.TrimSpace(t)
		// Ignore `[!LOCKED]` stub blockquote lines inside public section hash calculation so
		// sealing or updating an Only Me stub does not spuriously mark the public prose as modified.
		if strings.HasPrefix(trimmed, "> [!LOCKED]") || strings.HasPrefix(strings.ToUpper(trimmed), "> [!LOCKED]") {
			inLockedQuote = true
			continue
		}
		if inLockedQuote {
			if strings.HasPrefix(trimmed, ">") {
				continue
			}
			inLockedQuote = false
		}
		if strings.Contains(t, "Sealed in Nektar (`Only Me`") {
			continue
		}
		cleaned = append(cleaned, t)
	}
	return strings.TrimSpace(strings.Join(cleaned, "\n"))
}

// StubReplacement maps an `[!ONLY-ME]` (or `[!LOCKED]`) byte span to its replacement Markdown text.
type StubReplacement struct {
	StartByte   int
	EndByte     int
	Replacement string
}

// FormatLockedStub renders the deterministic CommonMark `[!LOCKED]` stub written onto disk.
// Includes a 1-click loopback link to read, edit, or unlock the encrypted item in the local
// Nektar Vault Viewer while preserving the exact `<memory>#<seq>` and `eh:<prefix>` tokens.
func FormatLockedStub(memoryName string, seq int64, ehHex string) string {
	ehShort := strings.ToLower(strings.TrimSpace(ehHex))
	if len(ehShort) > 8 {
		ehShort = ehShort[:8]
	}
	if ehShort == "" {
		ehShort = "00000000"
	}
	viewURL := fmt.Sprintf("%s/vault/item?space=%s&seq=%d", LocalVaultBaseURL(), url.QueryEscape(memoryName), seq)
	return fmt.Sprintf(
		"> [!LOCKED] Encrypted in Nektar (hidden from disk)\n"+
			"> [Open, edit, or unlock in Nektar](%s) · or ask **Hermes** to read it.\n"+
			"> Sealed ref: `%s#%d` · `eh:%s`\n",
		viewURL, memoryName, seq, ehShort,
	)
}

// FormatUnsealedOnlyMeBlock restores an `[!ONLY-ME]` CommonMark alert block from decrypted vault text.
func FormatUnsealedOnlyMeBlock(plaintext string) string {
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(plaintext, "\r\n", "\n")), "\n")
	var sb strings.Builder
	sb.WriteString("> [!ONLY-ME]\n")
	for _, ln := range lines {
		if strings.TrimSpace(ln) == "" {
			sb.WriteString(">\n")
		} else {
			sb.WriteString("> ")
			sb.WriteString(ln)
			sb.WriteByte('\n')
		}
	}
	return sb.String()
}

// ApplyStubReplacements applies non-overlapping byte-span replacements against normalized `\n` source bytes.
func ApplyStubReplacements(src []byte, reps []StubReplacement) []byte {
	normSrc := normalizeMarkdownBytes(src)
	if len(reps) == 0 {
		return normSrc
	}
	sorted := append([]StubReplacement(nil), reps...)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].StartByte < sorted[j].StartByte
	})
	var out bytes.Buffer
	cur := 0
	for _, r := range sorted {
		if r.StartByte < cur || r.StartByte > len(normSrc) || r.EndByte < r.StartByte || r.EndByte > len(normSrc) {
			continue
		}
		out.Write(normSrc[cur:r.StartByte])
		rep := r.Replacement
		if r.StartByte > 0 && normSrc[r.StartByte-1] != '\n' && !strings.HasPrefix(rep, "\n") {
			out.WriteByte('\n')
		}
		out.WriteString(rep)
		if r.EndByte < len(normSrc) && !strings.HasSuffix(rep, "\n") {
			out.WriteByte('\n')
		}
		cur = r.EndByte
	}
	if cur < len(normSrc) {
		out.Write(normSrc[cur:])
	}
	return out.Bytes()
}

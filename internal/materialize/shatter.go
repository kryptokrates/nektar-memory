package materialize

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
)

const (
	// SpineSchemaV1 identifies the ordered DocumentSpine fragment payload (`Class: "doc-spine"`).
	SpineSchemaV1 = "nektar-doc-spine/v1"
	// DocSpineClass marks structural spine metadata fragments (excluded from FTS5 prose search).
	DocSpineClass = "doc-spine"
	// DocSlotClass marks ordered document slot fragments.
	DocSlotClass = "doc-slot"
	// LockVaultClass marks CLKA Level-80 siphoned secret fragments.
	LockVaultClass = "only-me-vault"
	// LockVaultLevel is the CLKA Level-80 clearance tier for siphoned `[!LOCK]` / `[LOCK]` blocks.
	LockVaultLevel = 80

	LockSyntaxMDCallout = "md_callout"
	LockSyntaxMDComment = "md_comment"
	LockSyntaxBracket   = "txt_bracket"
)

var (
	reMDLockAlertHeader   = regexp.MustCompile(`(?i)^\[\!(?:LOCK|ONLY[-_]ME)\]\s*`)
	reMDLockedAlertHeader = regexp.MustCompile(`(?i)^\[\!LOCKED\]\s*`)
	reHTMLLockOpen        = regexp.MustCompile(`(?i)<!--\s*nektar:(?:lock|only[-_]me)\s*-->`)
	reHTMLLockClose       = regexp.MustCompile(`(?i)<!--\s*/nektar:(?:lock|only[-_]me)\s*-->`)
	reBracketLock         = regexp.MustCompile(`(?is)\[!?LOCK\](.*?)\[/!?LOCK\]`)
	reBracketLockedStub   = regexp.MustCompile(`\[LOCKED:\s*([a-zA-Z0-9._/-]+)#([0-9]+)\s+eh:([0-9a-fA-F]+)\]`)
	reMDStubRef           = regexp.MustCompile("`([a-zA-Z0-9._/-]+)#([0-9]+)`")
	reMDStubEH            = regexp.MustCompile("`eh:([0-9a-fA-F]+)`")
	reSlugClean           = regexp.MustCompile(`[^a-z0-9]+`)
	reLockIdxToken        = regexp.MustCompile(`\{\{NEKTAR_LOCK_IDX:([0-9]+)\}\}`)
	reLockRefToken        = regexp.MustCompile(`\{\{NEKTAR_LOCK:([a-zA-Z0-9._/-]+)#([0-9]+):([0-9a-fA-F]+):([a-z_]+)(?::([a-zA-Z0-9._/#-]+))?\}\}`)
)

// LockBlock captures one sensitive span siphoned out of a source file before Level-25 slot storage.
type LockBlock struct {
	Index      int    `json:"index"`
	Syntax     string `json:"syntax"` // md_callout | md_comment | txt_bracket
	SecretText string `json:"secretText"`
	OrigRaw    string `json:"-"`
	startByte  int
	endByte    int
}

// ShatteredSlot represents one ordered, losslessly reassemblable fragment of a document.
type ShatteredSlot struct {
	Key            string `json:"key"`
	Path           string `json:"path"`
	BodyTemplate   string `json:"bodyTemplate"`
	SeparatorAfter string `json:"separatorAfter"`
}

// ShatteredDoc holds the complete ordered decomposition of a text or Markdown document.
type ShatteredDoc struct {
	RelPath      string          `json:"relPath"`
	MediaType    string          `json:"mediaType"`
	SourceSHA256 string          `json:"sourceSha256"`
	Slots        []ShatteredSlot `json:"slots"`
	Locks        []LockBlock     `json:"locks,omitempty"`
}

// SpineSlot records one slot reference inside a persisted DocumentSpine.
type SpineSlot struct {
	Key            string `json:"key"`
	Path           string `json:"path"`
	SeparatorAfter string `json:"separatorAfter,omitempty"`
}

// DocumentSpine is stored as JSON in a `Class: "doc-spine"` fragment to enable 1:1 lossless reconstruction.
type DocumentSpine struct {
	Schema       string      `json:"schema"`
	RelPath      string      `json:"relPath"`
	MediaType    string      `json:"mediaType"`
	SourceSHA256 string      `json:"sourceSha256"`
	Slots        []SpineSlot `json:"slots"`
}

// NormalizeLF strips a leading UTF-8 BOM and normalizes CRLF to LF.
func NormalizeLF(raw []byte) []byte {
	trimmed := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	return bytes.ReplaceAll(trimmed, []byte("\r\n"), []byte("\n"))
}

// IsMarkdownFile reports whether relPath or mediaType denotes a CommonMark/MDX document.
func IsMarkdownFile(relPath, mediaType string) bool {
	ext := strings.ToLower(path.Ext(relPath))
	if ext == ".md" || ext == ".mdx" || ext == ".markdown" {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(mediaType), "text/markdown")
}

// FormatLockRefToken builds the deterministic internal slot placeholder linking a Level-80 fragment.
func FormatLockRefToken(space string, seq int64, eh16, syntax string, lockPath ...string) string {
	if syntax == "" {
		syntax = LockSyntaxBracket
	}
	if len(lockPath) > 0 && strings.TrimSpace(lockPath[0]) != "" {
		return fmt.Sprintf("{{NEKTAR_LOCK:%s#%d:%s:%s:%s}}", space, seq, eh16, syntax, strings.TrimSpace(lockPath[0]))
	}
	return fmt.Sprintf("{{NEKTAR_LOCK:%s#%d:%s:%s}}", space, seq, eh16, syntax)
}

// BindLockTokens substitutes temporary `{{NEKTAR_LOCK_IDX:i}}` markers with committed Level-80 references.
func BindLockTokens(bodyTemplate string, bind func(idx int) string) string {
	return reLockIdxToken.ReplaceAllStringFunc(bodyTemplate, func(tok string) string {
		m := reLockIdxToken.FindStringSubmatch(tok)
		if len(m) != 2 {
			return tok
		}
		idx, err := strconv.Atoi(m[1])
		if err != nil {
			return tok
		}
		return bind(idx)
	})
}

// FormatRedactedPlaceholder renders a safe Level-80 stub for disk/MCP output with zero secret leakage.
func FormatRedactedPlaceholder(isMD bool, space string, seq int64, eh16 string) string {
	if isMD {
		return fmt.Sprintf("> [!LOCKED]\n> Sealed in Nektar Vault (`%s#%d` · `eh:%s`). Run `nektar-memory materialize --unseal` locally as owner to restore.", space, seq, eh16)
	}
	return fmt.Sprintf("[LOCKED: %s#%d eh:%s]", space, seq, eh16)
}

// FormatUnsealedLock wraps decrypted secret plaintext back into its original source syntax.
func FormatUnsealedLock(syntax, secret string) string {
	clean := strings.TrimRight(strings.ReplaceAll(secret, "\r\n", "\n"), "\n")
	switch syntax {
	case LockSyntaxMDCallout:
		lines := strings.Split(clean, "\n")
		var b strings.Builder
		b.WriteString("> [!LOCK]")
		for _, ln := range lines {
			b.WriteByte('\n')
			if ln == "" {
				b.WriteString(">")
			} else {
				b.WriteString("> ")
				b.WriteString(ln)
			}
		}
		return b.String()
	case LockSyntaxMDComment:
		return "<!-- nektar:lock -->\n" + clean + "\n<!-- /nektar:lock -->"
	default:
		return "[LOCK]" + secret + "[/LOCK]"
	}
}

// ShatterDocumentAtomic keeps the entire document as a single immutable fragment,
// extracting only inline [!LOCK] spans into Locked Vault child blocks.
func ShatterDocumentAtomic(relPath, mediaType, rawText string) ShatteredDoc {
	return shatterDocument(relPath, mediaType, rawText, false)
}

// ShatterDocument decomposes any UTF-8 text or Markdown file into ordered lossless slots and Level-80 LockBlocks.
func ShatterDocument(relPath, mediaType, rawText string) ShatteredDoc {
	return shatterDocument(relPath, mediaType, rawText, true)
}

func shatterDocument(relPath, mediaType, rawText string, splitHeadings bool) ShatteredDoc {
	cleanRel := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(relPath), "\\", "/"), "/")
	normBytes := NormalizeLF([]byte(rawText))
	sum := sha256.Sum256(normBytes)
	srcSHA := hex.EncodeToString(sum[:])
	isMD := IsMarkdownFile(cleanRel, mediaType)
	mt := strings.TrimSpace(mediaType)
	if mt == "" {
		if isMD {
			mt = "text/markdown"
		} else {
			mt = "text/plain"
		}
	}

	locks := detectLockSpans(normBytes, isMD)
	substituted := preserveExistingRedactedStubs(applyTempLockTokens(normBytes, locks), isMD)

	var spans []namedSpan
	if splitHeadings {
		if isMD {
			spans = splitMarkdownSpans(substituted)
		} else {
			spans = splitPlainTextSpans(substituted)
		}
	}
	if len(spans) == 0 {
		spans = []namedSpan{{key: "doc", start: 0, end: len(substituted)}}
	}

	slots := make([]ShatteredSlot, 0, len(spans))
	for _, sp := range spans {
		rawSeg := string(substituted[sp.start:sp.end])
		body := strings.TrimRight(rawSeg, "\n")
		sep := rawSeg[len(body):]
		slots = append(slots, ShatteredSlot{
			Key:            sp.key,
			Path:           cleanRel + "#" + sp.key,
			BodyTemplate:   body,
			SeparatorAfter: sep,
		})
	}

	return ShatteredDoc{
		RelPath:      cleanRel,
		MediaType:    mt,
		SourceSHA256: srcSHA,
		Slots:        slots,
		Locks:        locks,
	}
}

type namedSpan struct {
	key   string
	start int
	end   int
}

type codeSpan struct{ start, end int }

func detectLockSpans(src []byte, isMD bool) []LockBlock {
	var codeSpans []codeSpan
	var locks []LockBlock
	if isMD {
		md := goldmark.New()
		doc := md.Parser().Parse(text.NewReader(src))
		_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
			if !entering {
				return ast.WalkContinue, nil
			}
			switch node := n.(type) {
			case *ast.FencedCodeBlock, *ast.CodeBlock:
				if st, en, ok := blockNodeSpan(src, n); ok {
					codeSpans = append(codeSpans, codeSpan{st, en})
				}
			case *ast.CodeSpan:
				if st, en, ok := inlineNodeSpan(n); ok {
					codeSpans = append(codeSpans, codeSpan{st, en})
				}
			case *ast.Blockquote:
				if blk, ok := parseMDCalloutLock(src, node); ok {
					locks = append(locks, blk)
					return ast.WalkSkipChildren, nil
				}
			}
			return ast.WalkContinue, nil
		})
		locks = append(locks, detectHTMLCommentLocks(src, codeSpans, locks)...)
	}
	locks = append(locks, detectBracketLocks(src, codeSpans, locks)...)
	sort.Slice(locks, func(i, j int) bool { return locks[i].startByte < locks[j].startByte })
	for i := range locks {
		locks[i].Index = i
	}
	return locks
}

func parseMDCalloutLock(src []byte, bq *ast.Blockquote) (LockBlock, bool) {
	st, en, ok := blockNodeSpan(src, bq)
	if !ok || en <= st {
		return LockBlock{}, false
	}
	// Trim trailing newline from blockquote span so the document separator stays outside the lock token.
	for en > st && src[en-1] == '\n' {
		en--
	}
	raw := string(src[st:en])
	lines := strings.Split(raw, "\n")
	if len(lines) == 0 {
		return LockBlock{}, false
	}
	first := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[0]), ">"))
	if reMDLockedAlertHeader.MatchString(first) || !reMDLockAlertHeader.MatchString(first) {
		return LockBlock{}, false
	}
	var bodyLines []string
	if rem := strings.TrimSpace(reMDLockAlertHeader.ReplaceAllString(first, "")); rem != "" {
		bodyLines = append(bodyLines, rem)
	}
	for _, ln := range lines[1:] {
		t := strings.TrimSpace(ln)
		t = strings.TrimPrefix(t, ">")
		t = strings.TrimPrefix(t, " ")
		bodyLines = append(bodyLines, t)
	}
	secret := strings.TrimSpace(strings.Join(bodyLines, "\n"))
	if secret == "" {
		return LockBlock{}, false
	}
	return LockBlock{
		Syntax:     LockSyntaxMDCallout,
		SecretText: secret,
		OrigRaw:    raw,
		startByte:  st,
		endByte:    en,
	}, true
}

func detectHTMLCommentLocks(src []byte, codes []codeSpan, existing []LockBlock) []LockBlock {
	var out []LockBlock
	pos := 0
	for pos < len(src) {
		loc := reHTMLLockOpen.FindIndex(src[pos:])
		if len(loc) != 2 {
			break
		}
		openSt, openEn := pos+loc[0], pos+loc[1]
		if inCodeOrLock(openSt, codes, existing) {
			pos = openEn
			continue
		}
		closeLoc := reHTMLLockClose.FindIndex(src[openEn:])
		if len(closeLoc) != 2 {
			break
		}
		closeSt, closeEn := openEn+closeLoc[0], openEn+closeLoc[1]
		secret := strings.TrimSpace(string(src[openEn:closeSt]))
		if secret != "" {
			out = append(out, LockBlock{
				Syntax:     LockSyntaxMDComment,
				SecretText: secret,
				OrigRaw:    string(src[openSt:closeEn]),
				startByte:  openSt,
				endByte:    closeEn,
			})
		}
		pos = closeEn
	}
	return out
}

func detectBracketLocks(src []byte, codes []codeSpan, existing []LockBlock) []LockBlock {
	masked := make([]byte, len(src))
	copy(masked, src)
	for _, c := range codes {
		for i := max(0, c.start); i < min(len(masked), c.end); i++ {
			masked[i] = ' '
		}
	}
	for _, l := range existing {
		for i := max(0, l.startByte); i < min(len(masked), l.endByte); i++ {
			masked[i] = ' '
		}
	}
	var out []LockBlock
	matches := reBracketLock.FindAllSubmatchIndex(masked, -1)
	for _, m := range matches {
		if len(m) < 4 {
			continue
		}
		st, en, innerSt, innerEn := m[0], m[1], m[2], m[3]
		secret := string(src[innerSt:innerEn])
		if strings.TrimSpace(secret) == "" {
			continue
		}
		out = append(out, LockBlock{
			Syntax:     LockSyntaxBracket,
			SecretText: secret,
			OrigRaw:    string(src[st:en]),
			startByte:  st,
			endByte:    en,
		})
	}
	return out
}

func inCodeOrLock(off int, codes []codeSpan, locks []LockBlock) bool {
	for _, c := range codes {
		if off >= c.start && off < c.end {
			return true
		}
	}
	for _, l := range locks {
		if off >= l.startByte && off < l.endByte {
			return true
		}
	}
	return false
}

func applyTempLockTokens(src []byte, locks []LockBlock) []byte {
	if len(locks) == 0 {
		return src
	}
	var buf bytes.Buffer
	cur := 0
	for i, l := range locks {
		if l.startByte < cur {
			continue
		}
		buf.Write(src[cur:l.startByte])
		fmt.Fprintf(&buf, "{{NEKTAR_LOCK_IDX:%d}}", i)
		cur = l.endByte
	}
	if cur < len(src) {
		buf.Write(src[cur:])
	}
	return buf.Bytes()
}

// preserveExistingRedactedStubs converts already-redacted `[!LOCKED]` / `[LOCKED: ...]` disk placeholders
// back into `{{NEKTAR_LOCK:space#seq:eh:syntax}}` references so re-ingesting a materialized file preserves vault links.
func preserveExistingRedactedStubs(src []byte, isMD bool) []byte {
	s := string(src)
	s = reBracketLockedStub.ReplaceAllString(s, "{{NEKTAR_LOCK:$1#$2:$3:txt_bracket}}")
	if !isMD || !strings.Contains(s, "[!LOCKED]") {
		return []byte(s)
	}
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	for i := 0; i < len(lines); i++ {
		tr := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[i]), ">"))
		if !reMDLockedAlertHeader.MatchString(tr) {
			out = append(out, lines[i])
			continue
		}
		j := i + 1
		block := lines[i]
		for j < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[j]), ">") {
			block += "\n" + lines[j]
			j++
		}
		refM := reMDStubRef.FindStringSubmatch(block)
		ehM := reMDStubEH.FindStringSubmatch(block)
		if len(refM) == 3 && len(ehM) == 2 {
			out = append(out, fmt.Sprintf("{{NEKTAR_LOCK:%s#%s:%s:%s}}", refM[1], refM[2], ehM[1], LockSyntaxMDCallout))
			i = j - 1
			continue
		}
		out = append(out, lines[i])
	}
	return []byte(strings.Join(out, "\n"))
}

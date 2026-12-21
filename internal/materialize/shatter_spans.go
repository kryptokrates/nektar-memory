package materialize

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
)

func blockNodeSpan(src []byte, n ast.Node) (int, int, bool) {
	minStart := len(src) + 1
	maxEnd := -1
	_ = ast.Walk(n, func(cur ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		if cur.Type() == ast.TypeBlock || cur.Type() == ast.TypeDocument {
			lines := cur.Lines()
			for i := 0; i < lines.Len(); i++ {
				seg := lines.At(i)
				if seg.Start < minStart {
					minStart = seg.Start
				}
				if seg.Stop > maxEnd {
					maxEnd = seg.Stop
				}
			}
		}
		return ast.WalkContinue, nil
	})
	if maxEnd < 0 || minStart > maxEnd {
		return 0, 0, false
	}
	for minStart > 0 && src[minStart-1] != '\n' {
		minStart--
	}
	for maxEnd < len(src) && src[maxEnd-1] != '\n' {
		maxEnd++
	}
	return minStart, maxEnd, true
}

func inlineNodeSpan(n ast.Node) (int, int, bool) {
	minStart := int(^uint(0) >> 1)
	maxEnd := -1
	for c := n.FirstChild(); c != nil; c = c.NextSibling() {
		if t, ok := c.(*ast.Text); ok {
			if t.Segment.Start < minStart {
				minStart = t.Segment.Start
			}
			if t.Segment.Stop > maxEnd {
				maxEnd = t.Segment.Stop
			}
		}
	}
	if maxEnd < 0 {
		return 0, 0, false
	}
	return minStart, maxEnd, true
}

func detectFrontmatterEnd(src []byte) int {
	if !bytes.HasPrefix(src, []byte("---\n")) {
		return 0
	}
	rest := src[4:]
	idx := bytes.Index(rest, []byte("\n---\n"))
	if idx >= 0 {
		end := 4 + idx + 5
		for end < len(src) && src[end] == '\n' {
			end++
		}
		return end
	}
	if bytes.HasSuffix(rest, []byte("\n---")) {
		return len(src)
	}
	return 0
}

func slugifyHeading(title string) string {
	s := strings.ToLower(strings.TrimSpace(title))
	s = reSlugClean.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if s == "" {
		return "section"
	}
	if len(s) > 36 {
		s = strings.Trim(s[:36], "-")
	}
	return s
}

func splitMarkdownSpans(src []byte) []namedSpan {
	if len(src) == 0 {
		return nil
	}
	var out []namedSpan
	fmEnd := detectFrontmatterEnd(src)
	if fmEnd > 0 {
		out = append(out, namedSpan{key: "slot_0000_frontmatter", start: 0, end: fmEnd})
	}
	body := src[fmEnd:]
	if len(body) == 0 {
		return out
	}

	md := goldmark.New()
	doc := md.Parser().Parse(text.NewReader(body))
	type headingMark struct {
		offset int
		slug   string
	}
	var headings []headingMark
	usedSlugs := make(map[string]int)
	for child := doc.FirstChild(); child != nil; child = child.NextSibling() {
		h, ok := child.(*ast.Heading)
		if !ok {
			continue
		}
		st, _, hOK := blockNodeSpan(body, h)
		if !hOK {
			continue
		}
		var titleBuf bytes.Buffer
		for c := h.FirstChild(); c != nil; c = c.NextSibling() {
			if t, tOK := c.(*ast.Text); tOK {
				titleBuf.Write(t.Segment.Value(body))
			}
		}
		baseSlug := slugifyHeading(titleBuf.String())
		usedSlugs[baseSlug]++
		slug := baseSlug
		if usedSlugs[baseSlug] > 1 {
			slug = fmt.Sprintf("%s-%d", baseSlug, usedSlugs[baseSlug])
		}
		headings = append(headings, headingMark{offset: fmEnd + st, slug: slug})
	}

	ord := 10
	if len(headings) == 0 {
		out = append(out, namedSpan{key: fmt.Sprintf("slot_%04d_body", ord), start: fmEnd, end: len(src)})
		return out
	}
	if headings[0].offset > fmEnd {
		out = append(out, namedSpan{key: fmt.Sprintf("slot_%04d_intro", ord), start: fmEnd, end: headings[0].offset})
		ord += 10
	}
	for i, h := range headings {
		end := len(src)
		if i+1 < len(headings) {
			end = headings[i+1].offset
		}
		out = append(out, namedSpan{
			key:   fmt.Sprintf("slot_%04d_%s", ord, h.slug),
			start: h.offset,
			end:   end,
		})
		ord += 10
	}
	return out
}

// splitPlainTextSpans partitions UTF-8 text on blank-line boundaries (`\n\n+`), grouping tiny
// adjacent paragraphs up to ~1200 bytes so every byte and blank-line separator is preserved 1:1.
func splitPlainTextSpans(src []byte) []namedSpan {
	if len(src) == 0 {
		return nil
	}
	const targetSpanBytes = 1200
	var boundaries []int
	i := 0
	for i < len(src) {
		if src[i] == '\n' && i+1 < len(src) && src[i+1] == '\n' {
			j := i + 2
			for j < len(src) && src[j] == '\n' {
				j++
			}
			if j < len(src) {
				boundaries = append(boundaries, j)
			}
			i = j
			continue
		}
		i++
	}
	if len(boundaries) == 0 {
		return []namedSpan{{key: "slot_0010_block", start: 0, end: len(src)}}
	}

	var out []namedSpan
	curStart := 0
	ord := 10
	for _, b := range boundaries {
		if b-curStart >= targetSpanBytes {
			out = append(out, namedSpan{
				key:   fmt.Sprintf("slot_%04d_block", ord),
				start: curStart,
				end:   b,
			})
			ord += 10
			curStart = b
		}
	}
	if curStart < len(src) {
		out = append(out, namedSpan{
			key:   fmt.Sprintf("slot_%04d_block", ord),
			start: curStart,
			end:   len(src),
		})
	}
	return out
}

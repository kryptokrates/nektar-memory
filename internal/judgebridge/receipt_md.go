package judgebridge

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	reNektarReceiptToken = regexp.MustCompile(`\bnektarr1\.[A-Za-z0-9_-]{16,128}\b`)
	reNektarProofToken   = regexp.MustCompile(`\bnektarp1\.[A-Za-z0-9_-]{16,}\b`)
)

// EmbeddedReceiptRef describes one checkable Nektar receipt or proof token discovered inside a Markdown file.
type EmbeddedReceiptRef struct {
	Kind  string `json:"kind"` // receipt | proof
	Token string `json:"token"`
	Line  int    `json:"line"`
}

// FormatReceiptCallout formats a human-readable, machine-checkable Markdown callout block
// for embedding a verifiable nektarr1.* receipt or Immune System verdict inside a .md document.
func FormatReceiptCallout(verdict, receiptToken, verifyURL string) string {
	v := strings.ToUpper(strings.TrimSpace(verdict))
	if v == "" {
		v = "VERIFIED"
	}
	tok := strings.TrimSpace(receiptToken)
	var b strings.Builder
	fmt.Fprintf(&b, "> [!NOTE] Nektar Verdict: %s\n", v)
	if tok != "" {
		if strings.TrimSpace(verifyURL) != "" {
			fmt.Fprintf(&b, "> receipt: %s · [Verify ↗](%s)\n", tok, strings.TrimSpace(verifyURL))
		} else {
			fmt.Fprintf(&b, "> receipt: %s\n", tok)
		}
	}
	return b.String()
}

// ExtractEmbeddedReceipts scans Markdown bytes for checkable nektarr1.* and nektarp1.* tokens.
func ExtractEmbeddedReceipts(mdBytes []byte) []EmbeddedReceiptRef {
	lines := strings.Split(strings.ReplaceAll(string(mdBytes), "\r\n", "\n"), "\n")
	seen := make(map[string]bool)
	var out []EmbeddedReceiptRef
	for i, line := range lines {
		for _, m := range reNektarReceiptToken.FindAllString(line, -1) {
			if !seen[m] {
				seen[m] = true
				out = append(out, EmbeddedReceiptRef{Kind: "receipt", Token: m, Line: i + 1})
			}
		}
		for _, m := range reNektarProofToken.FindAllString(line, -1) {
			if !seen[m] {
				seen[m] = true
				out = append(out, EmbeddedReceiptRef{Kind: "proof", Token: m, Line: i + 1})
			}
		}
	}
	return out
}

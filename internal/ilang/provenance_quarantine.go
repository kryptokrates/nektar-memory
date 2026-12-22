package ilang

import (
	"fmt"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/core"
)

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
		for _, db := range ParseDocumentBlocks(files[name]) {
			keptLines = appendQuarantinedBlock(keptLines, db, srcClean, dateStr, seen, res)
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

func appendQuarantinedBlock(
	keptLines []string,
	db DocumentBlock,
	srcClean, dateStr string,
	seen map[string]bool,
	res *ImportQuarantineResult,
) []string {
	blk := db.Parsed
	switch blk.Kind {
	case "FACT", "LESSON", "DECIDE", "BOUNDARY", "GENE", "EXCLUDE":
	default:
		// STATE, PROGRESS, EVIDENCE, EVENT stay out of imported advisory notes.
		return keptLines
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
		blk = convertBoundaryToAdvisoryFact(blk)
		res.ConvertedAdvisory++
	}

	id := blk.BlockIdentityKey()
	if seen[id] {
		res.DroppedDuplicates++
		return keptLines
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
	return appendQuarantinedBodyLines(keptLines, blk.Kind, db.BodyLines, dateStr, res)
}

func convertBoundaryToAdvisoryFact(blk *core.CanonicalProvenanceBlock) *core.CanonicalProvenanceBlock {
	never := normText(blk.KV["never"])
	slug := strings.ToLower(strings.Trim(reSlugClean.ReplaceAllString(never, "_"), "_"))
	if len(slug) > 40 {
		slug = slug[:40]
	}
	if slug == "" {
		slug = "boundary"
	}
	converted, _ := core.ParseProvenanceBlock(fmt.Sprintf("::FACT{key:imported_boundary_%s|value:%s|conf:tentative}", slug, never))
	return converted
}

func appendQuarantinedBodyLines(keptLines []string, kind string, bodyLines []string, dateStr string, res *ImportQuarantineResult) []string {
	for _, bodyLine := range bodyLines {
		if kind != "GENE" {
			keptLines = append(keptLines, bodyLine)
			continue
		}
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
		keptLines = append(keptLines, fmt.Sprintf("  %s|by:imported|last:%s", head, dateStr))
	}
	return keptLines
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

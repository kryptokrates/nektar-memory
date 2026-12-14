package ilang

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/core"
)

// Mem-Forever v3.3/v3.4 anti-context-rot TTL thresholds (in calendar days).
// Owner-sourced / BRC-100 owner-signed blocks are permanently exempt from TTL decay.
const (
	TentativeTTLDays      = 30
	AgentConfirmedTTLDays = 90
	AgentTraitTTLDays     = AgentConfirmedTTLDays + TentativeTTLDays // 120 days
)

var reEdgeSplit = regexp.MustCompile(`[\s,;]+`)

// DecayFinding describes one non-owner declaration block or trait line past its 30d/90d/120d freshness window.
type DecayFinding struct {
	File    string `json:"file"`
	Line    int    `json:"line"` // 1-based
	Kind    string `json:"kind"`
	Rule    string `json:"rule"` // tentative_expired | agent_confirmed_stale | trait_expired
	AgeDays int    `json:"ageDays"`
	Text    string `json:"text"`
}

// EdgeFinding describes a broken `why:`, `used_by:`, or `::EXCLUDE` `out:` reference to a non-existent constant/door.
type EdgeFinding struct {
	File   string `json:"file"`
	Line   int    `json:"line"` // 1-based
	Key    string `json:"key"`
	Field  string `json:"field"` // why | used_by | out
	Target string `json:"target"`
}

// OrphanFinding describes a `::FACT` constant with no `why:` reason and zero incoming references across the brain.
type OrphanFinding struct {
	File string `json:"file"`
	Line int    `json:"line"` // 1-based
	Key  string `json:"key"`
}

// StaleFileFinding describes an OKF Markdown note whose YAML frontmatter `stale_after: YYYY-MM-DD` date has passed.
type StaleFileFinding struct {
	File       string `json:"file"`
	StaleAfter string `json:"staleAfter"`
}

// HygieneReport summarizes read-time TTL decay, OKF `stale_after`, broken constant edges, and orphan `::FACT`s.
type HygieneReport struct {
	ConstantsChecked  int                `json:"constantsChecked"`
	ExclusionsChecked int                `json:"exclusionsChecked"`
	Decays            []DecayFinding     `json:"decays,omitempty"`
	MissingEdges      []EdgeFinding      `json:"missingEdges,omitempty"`
	OrphanFacts       []OrphanFinding    `json:"orphanFacts,omitempty"`
	StaleFiles        []StaleFileFinding `json:"staleFiles,omitempty"`
}

// HasIssues reports whether any broken edge, expired non-owner block, orphan constant, or stale file was found.
func (h *HygieneReport) HasIssues() bool {
	if h == nil {
		return false
	}
	return len(h.Decays) > 0 || len(h.MissingEdges) > 0 || len(h.OrphanFacts) > 0 || len(h.StaleFiles) > 0
}

// ScanHygieneOpts configures a deterministic offline brain hygiene scan.
type ScanHygieneOpts struct {
	Space         string
	OwnerPubHex   string
	Files         map[string]string // POSIX relPath -> Markdown content
	KnownDoors    map[string]bool   // normalized uppercase door identifiers
	KnownLogDates map[string]bool   // YYYY-MM-DD stems under log/
	Now           time.Time
}

func extractFrontmatterStaleAfter(text string) string {
	norm := strings.ReplaceAll(strings.TrimPrefix(text, "\xef\xbb\xbf"), "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "---" {
		return ""
	}
	for i := 1; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		if t == "---" {
			break
		}
		k, v, ok := strings.Cut(t, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), "stale_after") {
			val := strings.Trim(strings.TrimSpace(v), `"'`)
			if reISODate.MatchString(val) {
				return val
			}
		}
	}
	return ""
}

func daysSinceISO(dateStr string, now time.Time) (int, bool) {
	d := strings.TrimSpace(dateStr)
	if !reISODate.MatchString(d) {
		return 0, false
	}
	parsed, err := time.Parse("2006-01-02", d)
	if err != nil {
		return 0, false
	}
	todayUTC := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC)
	diff := int(todayUTC.Sub(parsed).Hours() / 24)
	return diff, true
}

// ScanBrainHygiene audits `soul/`, `memory/`, and `handoff/` Markdown files for 30d/90d non-owner TTL decay,
// OKF `stale_after` expiration, broken `why:`/`used_by:`/`::EXCLUDE` edges, and orphan `::FACT` constants.
func ScanBrainHygiene(opts ScanHygieneOpts) *HygieneReport {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	todayISO := now.UTC().Format("2006-01-02")
	rep := &HygieneReport{}

	isOwnerAuthored := func(by, rawLine string) bool {
		if core.IsOwnerProvenanceSource(by) {
			return true
		}
		if strings.TrimSpace(opts.OwnerPubHex) != "" && strings.Contains(rawLine, "sig:") {
			if _, err := core.VerifyProvenanceBlockSignature(opts.OwnerPubHex, opts.Space, rawLine); err == nil {
				return true
			}
		}
		return false
	}

	// Deterministic sorted file traversal.
	var paths []string
	for p := range opts.Files {
		norm := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(p)), "./")
		if norm != "" {
			paths = append(paths, norm)
		}
	}
	sort.Strings(paths)

	knownIDs := make(map[string]bool)
	for k, v := range opts.KnownDoors {
		if v {
			norm := core.NormalizeDoorIdentifier(k)
			if norm != "" {
				knownIDs[norm] = true
			}
		}
	}
	logDates := make(map[string]bool)
	for d, v := range opts.KnownLogDates {
		if v {
			clean := strings.TrimPrefix(strings.TrimSpace(d), "log:")
			logDates[clean] = true
			knownIDs["log:"+clean] = true
			knownIDs[clean] = true
		}
	}

	type factLoc struct {
		file  string
		line  int
		key   string
		block DocumentBlock
	}
	type exclLoc struct {
		file  string
		line  int
		id    string
		block DocumentBlock
	}
	var facts []factLoc
	var excls []exclLoc

	// Pass 1: Collect all defined IDs, OKF `stale_after`, and TTL decay findings.
	for _, rel := range paths {
		low := strings.ToLower(rel)
		if strings.HasPrefix(low, "log/") && strings.HasSuffix(low, ".md") {
			stem := strings.TrimSuffix(filepath.Base(rel), filepath.Ext(rel))
			if reISODate.MatchString(stem) {
				logDates[stem] = true
				knownIDs["log:"+stem] = true
				knownIDs[stem] = true
			}
			continue
		}
		content := opts.Files[rel]
		if content == "" {
			content = opts.Files["./"+rel]
		}
		if sa := extractFrontmatterStaleAfter(content); sa != "" && sa < todayISO {
			rep.StaleFiles = append(rep.StaleFiles, StaleFileFinding{File: rel, StaleAfter: sa})
		}
		if !IsProvenanceWatchedPath(rel) && !strings.EqualFold(rel, "soul/evidence.md") {
			continue
		}

		blocks := ParseDocumentBlocks(content)
		for _, db := range blocks {
			k := db.Parsed.Kind
			kv := db.Parsed.KV
			switch k {
			case "FACT":
				fk := strings.TrimSpace(kv["key"])
				if fk != "" {
					knownIDs[fk] = true
					knownIDs[strings.ToUpper(fk)] = true
					facts = append(facts, factLoc{file: rel, line: db.StartLine + 1, key: fk, block: db})
				}
			case "LESSON":
				if lid := strings.TrimSpace(kv["id"]); lid != "" {
					knownIDs[lid] = true
					knownIDs[strings.ToUpper(lid)] = true
				}
			case "GENE", "STATE":
				if ent := strings.TrimPrefix(strings.TrimSpace(db.Parsed.Entity), "@"); ent != "" {
					knownIDs[ent] = true
					knownIDs[strings.ToUpper(ent)] = true
				}
			case "EXCLUDE":
				eid := strings.TrimSpace(db.Parsed.Entity)
				if eid == "" {
					eid = strings.TrimSpace(kv["id"])
				}
				if eid != "" {
					knownIDs[eid] = true
					knownIDs[strings.ToUpper(eid)] = true
				}
				excls = append(excls, exclLoc{file: rel, line: db.StartLine + 1, id: eid, block: db})
			case "EVIDENCE":
				if q := strings.TrimSpace(kv["q"]); q != "" {
					knownIDs["q:"+q] = true
				}
			}

			if !IsProvenanceWatchedPath(rel) {
				continue
			}
			by := strings.TrimSpace(kv["by"])
			ownerBlock := isOwnerAuthored(by, db.Parsed.Raw)

			// TTL decay check on non-owner FACT / LESSON / EXCLUDE blocks carrying `last:YYYY-MM-DD`.
			if !ownerBlock && (k == "FACT" || k == "LESSON" || k == "EXCLUDE") {
				if age, ok := daysSinceISO(kv["last"], now); ok {
					conf := strings.ToLower(strings.TrimSpace(kv["conf"]))
					if conf == "tentative" && age > TentativeTTLDays {
						rep.Decays = append(rep.Decays, DecayFinding{
							File: rel, Line: db.StartLine + 1, Kind: k,
							Rule: "tentative_expired", AgeDays: age, Text: db.Parsed.Raw,
						})
					} else if conf == "confirmed" && age > AgentConfirmedTTLDays {
						rep.Decays = append(rep.Decays, DecayFinding{
							File: rel, Line: db.StartLine + 1, Kind: k,
							Rule: "agent_confirmed_stale", AgeDays: age, Text: db.Parsed.Raw,
						})
					}
				}
			}
			if k == "GENE" && !ownerBlock {
				for idx, bl := range db.BodyLines {
					_, tkv := splitTraitLine(bl)
					if isOwnerAuthored(tkv["by"], db.Parsed.Raw) {
						continue
					}
					if age, ok := daysSinceISO(tkv["last"], now); ok && age > AgentTraitTTLDays {
						rep.Decays = append(rep.Decays, DecayFinding{
							File: rel, Line: db.StartLine + 2 + idx, Kind: "TA",
							Rule: "trait_expired", AgeDays: age, Text: bl,
						})
					}
				}
			}
		}
	}

	rep.ConstantsChecked = len(facts)
	rep.ExclusionsChecked = len(excls)

	// Pass 2: Verify `why:` and `used_by:` edges and track incoming references to detect orphan `::FACT` constants.
	referenced := make(map[string]bool)
	for _, fl := range facts {
		for _, field := range []string{"why", "used_by"} {
			rawVal := strings.TrimSpace(fl.block.Parsed.KV[field])
			if rawVal == "" || strings.EqualFold(rawVal, "none") {
				continue
			}
			for _, tok := range reEdgeSplit.Split(rawVal, -1) {
				target := strings.TrimPrefix(strings.TrimSpace(tok), "@")
				if target == "" || strings.EqualFold(target, "none") {
					continue
				}
				referenced[target] = true
				referenced[strings.ToUpper(target)] = true
				if !knownIDs[target] && !knownIDs[strings.ToUpper(target)] {
					rep.MissingEdges = append(rep.MissingEdges, EdgeFinding{
						File: fl.file, Line: fl.line, Key: fl.key, Field: field, Target: target,
					})
				}
			}
		}
	}

	// Pass 3: Verify `::EXCLUDE` `out:` refuting constants and credit them as incoming references.
	for _, ex := range excls {
		outs := core.SplitSemicolonItems(ex.block.Parsed.KV["out"])
		if len(outs) == 0 {
			rep.MissingEdges = append(rep.MissingEdges, EdgeFinding{
				File: ex.file, Line: ex.line, Key: ex.id, Field: "out", Target: "empty",
			})
			continue
		}
		for _, o := range outs {
			m := reRefuteEntry.FindStringSubmatch(o)
			if m == nil || strings.TrimSpace(m[2]) == "" {
				rep.MissingEdges = append(rep.MissingEdges, EdgeFinding{
					File: ex.file, Line: ex.line, Key: ex.id, Field: "out", Target: o,
				})
				continue
			}
			refConst := strings.TrimSpace(m[2])
			stripped := strings.TrimPrefix(strings.TrimPrefix(refConst, "@"), "fact:")
			referenced[stripped] = true
			referenced[strings.ToUpper(stripped)] = true
			if len(knownIDs) > 0 {
				if err := validateExclusionRefuter(refConst, knownIDs); err != nil {
					rep.MissingEdges = append(rep.MissingEdges, EdgeFinding{
						File: ex.file, Line: ex.line, Key: ex.id, Field: "out", Target: refConst,
					})
				}
			}
		}
	}

	for _, fl := range facts {
		whyVal := strings.TrimSpace(fl.block.Parsed.KV["why"])
		hasWhy := whyVal != "" && !strings.EqualFold(whyVal, "none")
		isReferenced := referenced[fl.key] || referenced[strings.ToUpper(fl.key)]
		if !hasWhy && !isReferenced {
			rep.OrphanFacts = append(rep.OrphanFacts, OrphanFinding{
				File: fl.file, Line: fl.line, Key: fl.key,
			})
		}
	}
	return rep
}

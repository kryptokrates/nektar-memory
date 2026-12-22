package service

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
)

const activeRulesHeaderTmpl = "---\nnektar_generated: true\nnektar_readonly_view: true\nupdated_utc: %q\n---\n\n" +
	"# Nektar — Active Rules (Read-Only View)\n\n" +
	"> [!INFO] Read-Only Mirror from Nektar\n" +
	"> **Nektar is the single source of truth for your active rules.**\n" +
	"> This file is generated automatically for inspection in any Markdown editor (`_nektar/` is never imported back into memory).\n" +
	"> To add, change, or check a rule with a verifiable receipt, simply ask in your connected agent (`Claude Code`, `Cursor`, `Codex`, `Hermes`, or `OpenClaw`).\n" +
	"> *(Only `Public` and `Working Memory` rules are shown here; `Locked Vault` secrets never touch disk.)*\n\n"

func (a *App) buildActiveRulesMarkdown(ctx context.Context) []byte {
	var b strings.Builder
	nowUTC := time.Now().UTC().Format("2006-01-02 15:04:05 UTC")
	fmt.Fprintf(&b, activeRulesHeaderTmpl, nowUTC)
	if a == nil || a.Judge == nil || !a.Judge.Configured() {
		b.WriteString("_Immune System (:18420) is not configured on this instance yet. Run `nektar setup` (or `/nektar connect` in Hermes) to link it._\n")
		return []byte(b.String())
	}
	schemas, err := a.Judge.ListRulebookSchemas(ctx, 25)
	if err != nil {
		fmt.Fprintf(&b, "> [!WARNING] Immune System (:18420) Currently Unreachable\n> Could not query `%s` (%v). Run `nektar up` (or `/nektar start` in Hermes).\n", a.Judge.BaseURL(), err)
		return []byte(b.String())
	}
	if len(schemas) == 0 {
		b.WriteString("_No formal rules saved in Nektar yet. Ask your agent e.g. **\"Make this a hard rule in Nektar: max 500 EUR per purchase, no gambling\"**._\n")
		return []byte(b.String())
	}
	fmt.Fprintf(&b, "**Active Law Books:** %d · **Last synced:** `%s`\n\n", len(schemas), nowUTC)
	for _, sc := range schemas {
		renderRulebookMirrorSection(&b, sc)
	}
	return []byte(b.String())
}

func renderRulebookMirrorSection(b *strings.Builder, sc judgebridge.RulebookSchemaSummary) {
	fmt.Fprintf(b, "## `%s`\n\n- **Committed:** %d fact(s) · %d rule(s) · Epoch `%d`\n", sc.Shard, sc.FactCount, sc.RuleCount, sc.CurrentEpoch)
	if sc.RulesRoot != "" {
		shortRoot := sc.RulesRoot
		if len(shortRoot) > 16 {
			shortRoot = shortRoot[:16] + "…"
		}
		fmt.Fprintf(b, "- **Rules Root:** `%s`\n", shortRoot)
	}
	writeBacktickBullet := func(label string, items []string) {
		if len(items) == 0 {
			return
		}
		b.WriteString(label)
		for i, v := range items {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(b, "`%s`", v)
		}
		b.WriteString("\n")
	}
	writeBacktickBullet("- **Hard Bans (`Public` zone):** ", sc.Prohibitions)
	writeBacktickBullet("- **Check Inputs:** ", sc.RequiredInputs)

	var tiers []int
	for t := range sc.RulesByTier {
		if t <= 25 {
			tiers = append(tiers, t)
		}
	}
	sort.Ints(tiers)
	if len(tiers) > 0 {
		b.WriteString("\n```prolog\n")
		seen := make(map[string]bool)
		for _, t := range tiers {
			zone := "Working Memory"
			if t <= 0 {
				zone = "Public"
			}
			for _, clause := range sc.RulesByTier[t] {
				clean := strings.TrimSpace(clause)
				key := fmt.Sprintf("%d|%s", t, clean)
				if clean != "" && !seen[key] {
					seen[key] = true
					fmt.Fprintf(b, "%% [%s]\n%s\n", zone, clean)
				}
			}
		}
		b.WriteString("```\n")
	}
	b.WriteString("\n")
}

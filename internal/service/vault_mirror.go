package service

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/natefinch/atomic"

	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
)

const (
	vaultMirrorDirName  = "_nektar"
	vaultMirrorFileName = "ACTIVE_RULES.md"
)

// RefreshVaultRuleMirrors renders a fresh read-only `<vault>/_nektar/ACTIVE_RULES.md` snapshot
// from the connected Nektar Robot Judge (strictly capped at Tier <= 25) across all attached vaults.
func (a *App) RefreshVaultRuleMirrors(ctx context.Context) (int, error) {
	if a == nil {
		return 0, nil
	}
	vaults := a.loadAttachedVaultsRaw()
	if len(vaults) == 0 {
		return 0, nil
	}
	content := a.buildActiveRulesMarkdown(ctx)
	updated := 0
	var lastErr error
	for _, v := range vaults {
		info, err := os.Stat(v.Path)
		if err != nil || !info.IsDir() {
			continue
		}
		if _, wErr := writeRulesMirrorBytes(v.Path, content); wErr != nil {
			lastErr = wErr
			continue
		}
		updated++
	}
	return updated, lastErr
}

func (a *App) writeVaultRulesMirror(ctx context.Context, vaultDir string) (string, error) {
	content := a.buildActiveRulesMarkdown(ctx)
	return writeRulesMirrorBytes(vaultDir, content)
}

func writeRulesMirrorBytes(vaultDir string, content []byte) (string, error) {
	dir := filepath.Join(vaultDir, vaultMirrorDirName)
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // user-attached Obsidian vault mirror folder
		return "", err
	}
	dst := filepath.Join(dir, vaultMirrorFileName)
	if err := atomic.WriteFile(dst, bytes.NewReader(content)); err != nil {
		return "", err
	}
	return dst, nil
}

func (a *App) buildActiveRulesMarkdown(ctx context.Context) []byte {
	var b strings.Builder
	nowUTC := time.Now().UTC().Format("2006-01-02 15:04:05 UTC")

	b.WriteString("---\n")
	b.WriteString("nektar_generated: true\n")
	b.WriteString("nektar_readonly_view: true\n")
	fmt.Fprintf(&b, "updated_utc: %q\n", nowUTC)
	b.WriteString("---\n\n")
	b.WriteString("# Nektar — Active Rules (Read-Only View)\n\n")
	b.WriteString("> [!INFO] Read-Only Mirror from Nektar\n")
	b.WriteString("> **Nektar is the single source of truth for your active rules.**\n")
	b.WriteString("> This file is generated automatically for inspection in Obsidian (`_nektar/` is never imported back into memory).\n")
	b.WriteString("> To add, change, or check a rule with a verifiable receipt, simply ask in **Hermes**.\n")
	b.WriteString("> *(Only public/standard Tier ≤ 25 rules are shown here; private Tier-80 secrets never touch disk.)*\n\n")

	if a == nil || a.Judge == nil || !a.Judge.Configured() {
		b.WriteString("_Robot Judge is not configured on this instance yet. Run `/nektar connect` in Hermes to link it._\n")
		return []byte(b.String())
	}

	schemas, err := a.Judge.ListRulebookSchemas(ctx, 25)
	if err != nil {
		fmt.Fprintf(&b, "> [!WARNING] Robot Judge Currently Unreachable\n> Could not query `%s` (%v). Run `/nektar start` in Hermes.\n", a.Judge.BaseURL(), err)
		return []byte(b.String())
	}
	if len(schemas) == 0 {
		b.WriteString("_No formal rules saved in Nektar yet. Tell Hermes e.g. **\"Make this a hard rule in Nektar: max 500 EUR per purchase, no gambling\"**._\n")
		return []byte(b.String())
	}

	fmt.Fprintf(&b, "**Active Rulebooks:** %d · **Last synced:** `%s`\n\n", len(schemas), nowUTC)
	for _, sc := range schemas {
		renderRulebookMirrorSection(&b, sc)
	}
	return []byte(b.String())
}

func renderRulebookMirrorSection(b *strings.Builder, sc judgebridge.RulebookSchemaSummary) {
	fmt.Fprintf(b, "## `%s`\n\n", sc.Shard)
	fmt.Fprintf(b, "- **Committed:** %d fact(s) · %d rule(s) · Epoch `%d`\n", sc.FactCount, sc.RuleCount, sc.CurrentEpoch)
	if sc.RulesRoot != "" {
		shortRoot := sc.RulesRoot
		if len(shortRoot) > 16 {
			shortRoot = shortRoot[:16] + "…"
		}
		fmt.Fprintf(b, "- **Rules Root:** `%s`\n", shortRoot)
	}
	if len(sc.Prohibitions) > 0 {
		b.WriteString("- **Hard Bans (Tier 0):** ")
		for i, p := range sc.Prohibitions {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(b, "`%s`", p)
		}
		b.WriteString("\n")
	}
	if len(sc.RequiredInputs) > 0 {
		b.WriteString("- **Check Inputs:** ")
		for i, inp := range sc.RequiredInputs {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(b, "`%s`", inp)
		}
		b.WriteString("\n")
	}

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
			for _, clause := range sc.RulesByTier[t] {
				clean := strings.TrimSpace(clause)
				key := fmt.Sprintf("%d|%s", t, clean)
				if clean == "" || seen[key] {
					continue
				}
				seen[key] = true
				fmt.Fprintf(b, "%% [Tier %d]\n%s\n", t, clean)
			}
		}
		b.WriteString("```\n")
	}
	b.WriteString("\n")
}

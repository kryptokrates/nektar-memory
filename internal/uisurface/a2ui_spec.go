package uisurface

import (
	"encoding/json"
	"fmt"
	"strings"
)

const (
	// A2UIMimeType is the normative media type required by the A2UI v1.0 MCP Extension Specification.
	A2UIMimeType = "application/a2ui+json"
	// MCPAppMimeType is the normative media type required by SEP-1865 MCP Apps.
	MCPAppMimeType = "text/html;profile=mcp-app"

	A2UIMemoryURI = "a2ui://nektar/memory"
	A2UIVaultURI  = "a2ui://nektar/vault"
	MCPAppURI     = "ui://nektar/memory"

	A2UIBasicCatalogID = "https://a2ui.org/specification/v1_0/catalogs/basic/catalog.json"
)

// DualToolMeta returns the dual-advertised `_meta` map conforming simultaneously to:
//  1. A2UI v1.0 MCP Extension (`_meta["org.a2ui/ui"]` -> `a2ui://nektar/memory`)
//  2. SEP-1865 MCP Apps (`_meta["ui"]` -> `ui://nektar/memory`)
//  3. Antigravity side-pane & global entrypoints (`_meta["com.google.antigravity/ui"]`)
func DualToolMeta(includeEntrypoints bool) map[string]any {
	meta := map[string]any{
		"org.a2ui/ui": map[string]any{
			"resourceUri": A2UIMemoryURI,
		},
		"ui": map[string]any{
			"resourceUri": MCPAppURI,
			"visibility":  []string{"model", "app"},
		},
	}
	if includeEntrypoints {
		meta["com.google.antigravity/ui"] = map[string]any{
			"entrypoints": []map[string]any{
				{"type": "aux_pane", "title": "Memory & Vault"},
				{"type": "global", "title": "Nektar Memory"},
			},
		}
	}
	return meta
}

// MemoryLayoutTemplateJSON returns the cacheable static A2UI v1.0 layout template for `a2ui://nektar/memory`.
// Per A2UI v1.0 MCP Extension §Reading Layout Templates, it contains strictly declarative `createSurface`
// and `updateComponents` messages bound via JSON Pointers (`{"@path": "..."}`) and zero RPC envelopes.
func MemoryLayoutTemplateJSON() string {
	envelopes := []map[string]any{
		{
			"version": "1.0",
			"createSurface": map[string]any{
				"surfaceId": "nektar-memory",
				"catalogId": A2UIBasicCatalogID,
			},
		},
		{
			"version": "1.0",
			"updateComponents": map[string]any{
				"surfaceId": "nektar-memory",
				"components": []map[string]any{
					{"id": "root", "component": "Column", "children": []string{"header_row", "filter_row", "cards_list"}},
					{"id": "header_row", "component": "Row", "children": []string{"surface_title", "surface_counts"}},
					{"id": "surface_title", "component": "Text", "text": "Nektar Memory (Context · Public)", "variant": "h3"},
					{"id": "surface_counts", "component": "Text", "text": map[string]any{"@path": "/summaryLine"}, "variant": "caption"},
					{"id": "filter_row", "component": "Row", "children": []string{"space_selector", "zone_selector", "search_input"}},
					{"id": "space_selector", "component": "ChoicePicker", "label": "Space", "options": map[string]any{"@path": "/spaceOptions"}, "value": map[string]any{"@path": "/selectedSpace"}},
					{"id": "zone_selector", "component": "ChoicePicker", "label": "Zone", "options": []string{"all", "context", "public"}, "value": map[string]any{"@path": "/selectedZone"}},
					{"id": "search_input", "component": "TextField", "label": "Search memories", "value": map[string]any{"@path": "/searchQuery"}},
					{"id": "cards_list", "component": "List", "items": map[string]any{"@path": "/items"}, "itemTemplate": "memory_card"},
					{"id": "memory_card", "component": "Card", "child": "card_col"},
					{"id": "card_col", "component": "Column", "children": []string{"card_meta", "card_body", "card_actions"}},
					{"id": "card_meta", "component": "Text", "text": map[string]any{"@path": "id"}, "variant": "caption"},
					{"id": "card_body", "component": "Text", "text": map[string]any{"@path": "text"}},
					{"id": "card_actions", "component": "Row", "children": []string{"btn_edit", "btn_toggle_zone", "btn_delete"}},
					{"id": "btn_edit", "component": "Button", "label": "Edit", "action": map[string]any{"name": "memory.edit", "context": map[string]any{"space": map[string]any{"@path": "space"}, "seq": map[string]any{"@path": "seq"}}}},
					{"id": "btn_toggle_zone", "component": "Button", "label": map[string]any{"@path": "zoneLabel"}, "disabled": map[string]any{"@path": "publicBlocked"}, "action": map[string]any{"name": "memory.set_zone", "context": map[string]any{"space": map[string]any{"@path": "space"}, "seq": map[string]any{"@path": "seq"}}}},
					{"id": "btn_delete", "component": "Button", "label": "Delete", "action": map[string]any{"name": "memory.delete", "context": map[string]any{"space": map[string]any{"@path": "space"}, "seq": map[string]any{"@path": "seq"}}}},
				},
			},
		},
	}
	b, _ := json.Marshal(envelopes)
	return string(b)
}

// VaultLayoutTemplateJSON returns the cacheable static A2UI v1.0 layout template for `a2ui://nektar/vault`.
func VaultLayoutTemplateJSON() string {
	envelopes := []map[string]any{
		{
			"version": "1.0",
			"createSurface": map[string]any{
				"surfaceId": "nektar-vault",
				"catalogId": A2UIBasicCatalogID,
			},
		},
		{
			"version": "1.0",
			"updateComponents": map[string]any{
				"surfaceId": "nektar-vault",
				"components": []map[string]any{
					{"id": "root", "component": "Column", "children": []string{"vault_title", "vault_notice", "vault_list"}},
					{"id": "vault_title", "component": "Text", "text": "Nektar Vault (Secrets & Handles)", "variant": "h3"},
					{"id": "vault_notice", "component": "Text", "text": "Secret values never enter AI Context. Reveal is RAM-only for 30s.", "variant": "caption"},
					{"id": "vault_list", "component": "List", "items": map[string]any{"@path": "/items"}, "itemTemplate": "vault_row"},
					{"id": "vault_row", "component": "Card", "child": "vault_row_inner"},
					{"id": "vault_row_inner", "component": "Row", "children": []string{"vault_name", "vault_handle", "vault_masked"}},
					{"id": "vault_name", "component": "Text", "text": map[string]any{"@path": "name"}},
					{"id": "vault_handle", "component": "Text", "text": map[string]any{"@path": "handle"}, "variant": "caption"},
					{"id": "vault_masked", "component": "Text", "text": map[string]any{"@path": "masked"}, "variant": "caption"},
				},
			},
		},
	}
	b, _ := json.Marshal(envelopes)
	return string(b)
}

// BuildMemoryDataModelJSON constructs the per-call A2UI v1.0 `updateDataModel` envelope array.
func BuildMemoryDataModelJSON(feed *MemoryFeedResult) string {
	if feed == nil {
		feed = &MemoryFeedResult{OK: true, Spaces: []SpaceChip{}, Items: []MemoryCard{}}
	}
	spaceOpts := []string{"all"}
	for _, s := range feed.Spaces {
		spaceOpts = append(spaceOpts, s.Name)
	}
	selected := "all"
	if len(feed.ActiveSpaces) == 1 {
		selected = feed.ActiveSpaces[0]
	}
	items := make([]map[string]any, 0, len(feed.Items))
	for _, it := range feed.Items {
		items = append(items, map[string]any{
			"id":                it.ID,
			"space":             it.Space,
			"seq":               it.Seq,
			"zone":              it.Zone,
			"zoneLabel":         it.ZoneLabel,
			"text":              it.Text,
			"version":           it.Version,
			"author":            it.Author,
			"authorLabel":       it.AuthorLabel,
			"hasHistory":        it.HasHistory,
			"isHumanTruth":      it.IsHumanTruth,
			"canMakePublic":     it.CanMakePublic,
			"publicBlocked":     it.Zone != "public" && !it.CanMakePublic,
			"publicBlockReason": it.PublicBlockReason,
		})
	}
	envelopes := []map[string]any{
		{
			"version": "1.0",
			"updateDataModel": map[string]any{
				"surfaceId": "nektar-memory",
				"path":      "/",
				"value": map[string]any{
					"summaryLine":   fmt.Sprintf("%d Context · %d Public · %d Vault (isolated)", feed.ContextTotal, feed.PublicTotal, feed.VaultTotal),
					"spaceOptions":  spaceOpts,
					"selectedSpace": selected,
					"selectedZone":  "all",
					"searchQuery":   "",
					"spaces":        feed.Spaces,
					"items":         items,
					"contextTotal":  feed.ContextTotal,
					"publicTotal":   feed.PublicTotal,
					"vaultTotal":    feed.VaultTotal,
				},
			},
		},
	}
	b, _ := json.Marshal(envelopes)
	return string(b)
}

// FormatMarkdownCards renders a compact, human-readable text card fallback for Claude Code CLI,
// Hermes, Telegram, Slack, and MCP clients that do not render A2UI or MCP Apps iframes.
func FormatMarkdownCards(feed *MemoryFeedResult) string {
	if feed == nil || len(feed.Items) == 0 {
		return "No active memories in Context or Public yet."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "**Nektar Memory** — %d Context · %d Public *(Vault: %d isolated)*\n\n",
		feed.ContextTotal, feed.PublicTotal, feed.VaultTotal)
	maxItems := min(len(feed.Items), 15)
	for i := range maxItems {
		it := feed.Items[i]
		verTag := ""
		if it.Version > 1 {
			verTag = fmt.Sprintf(" · v%d", it.Version)
		}
		authorTag := ""
		if strings.TrimSpace(it.AuthorLabel) != "" {
			authorTag = " · " + it.AuthorLabel
		}
		humanTag := ""
		if it.IsHumanTruth {
			humanTag = " · Human"
		}
		snippet := strings.ReplaceAll(it.Text, "\n", " ")
		if len(snippet) > 160 {
			snippet = snippet[:160] + "…"
		}
		fmt.Fprintf(&b, "- **`%s`** `[%s%s%s%s]` — %s\n", it.ID, it.ZoneLabel, verTag, authorTag, humanTag, snippet)
	}
	if len(feed.Items) > maxItems {
		fmt.Fprintf(&b, "\n*(+%d more)*", len(feed.Items)-maxItems)
	}
	return b.String()
}

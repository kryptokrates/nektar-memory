package hooks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

const (
	// MaxRuledOutHookCards limits durable exclusions injected per prompt hook.
	MaxRuledOutHookCards = 3
	// MaxRuledOutHookBytes limits the entire dead-end warning block inside the 1,800 B cap.
	MaxRuledOutHookBytes = 360
)

// RuledOutBackend is an optional Backend extension returning durable `::EXCLUDE` warning lines.
type RuledOutBackend interface {
	SearchRuledOutWarnings(ctx context.Context, space, query string, limit int) ([]string, error)
}

// SearchRuledOutWarnings queries `GET /v1/spaces/{space}/ruled-out?q=...&limit=...` over loopback HTTP.
func (d *DaemonHTTPBackend) SearchRuledOutWarnings(ctx context.Context, space, query string, limit int) ([]string, error) {
	sp := strings.TrimSpace(space)
	if d == nil || d.BaseURL == "" || sp == "" {
		return nil, nil
	}
	if limit <= 0 {
		limit = MaxRuledOutHookCards
	}
	p := fmt.Sprintf("/v1/spaces/%s/ruled-out?q=%s&limit=%d",
		url.PathEscape(sp), url.QueryEscape(strings.TrimSpace(query)), limit)
	raw, code, err := d.doJSON(ctx, "", http.MethodGet, p, true, nil)
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var resp struct {
		Lines []string `json:"hookLines"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	return resp.Lines, nil
}

// CollectAndMergeDeadEnds fetches durable `::EXCLUDE` warnings (priority) plus ephemeral session
// dead-ends, deduplicates by normalized term overlap, and caps at <= 3 lines and <= 360 bytes.
func CollectAndMergeDeadEnds(ctx context.Context, b Backend, space, query, excludeSessionID string) []string {
	var durable []string
	if rb, ok := b.(RuledOutBackend); ok && strings.TrimSpace(query) != "" {
		if lines, err := rb.SearchRuledOutWarnings(ctx, space, query, MaxRuledOutHookCards); err == nil {
			durable = lines
		}
	}
	ephemeral := CollectScopedDeadEndWarnings(ctx, b, space, query, excludeSessionID)
	return MergeRuledOutAndSessionDeadEnds(durable, ephemeral, MaxRuledOutHookBytes)
}

// MergeRuledOutAndSessionDeadEnds keeps durable `::EXCLUDE` cards ahead of session dead-ends,
// dropping duplicate warnings and enforcing strict card & byte ceilings.
func MergeRuledOutAndSessionDeadEnds(durable, ephemeral []string, maxBytes int) []string {
	if maxBytes <= 0 {
		maxBytes = MaxRuledOutHookBytes
	}
	var out []string
	used := 0
	normSeen := make([]string, 0, MaxRuledOutHookCards)
	add := func(raw string) bool {
		line := strings.Join(strings.Fields(strings.TrimSpace(raw)), " ")
		if line == "" {
			return true
		}
		key := normDeadEndKey(line)
		if key != "" && slices.ContainsFunc(normSeen, func(prev string) bool {
			return strings.Contains(prev, key) || strings.Contains(key, prev)
		}) {
			return true
		}
		if len(line) > 160 {
			line = line[:157] + "..."
		}
		if used+len(line)+2 > maxBytes && len(out) > 0 {
			return false
		}
		out = append(out, line)
		if key != "" {
			normSeen = append(normSeen, key)
		}
		used += len(line) + 2
		return len(out) < MaxRuledOutHookCards
	}
	for _, d := range durable {
		if !add(d) {
			return out
		}
	}
	for _, e := range ephemeral {
		if !add(e) {
			return out
		}
	}
	return out
}

func normDeadEndKey(line string) string {
	s := strings.ToLower(strings.TrimSpace(line))
	if idx := strings.IndexByte(s, ']'); idx >= 0 && strings.HasPrefix(s, "[") {
		s = strings.TrimSpace(s[idx+1:])
	}
	if idx := strings.Index(s, " — "); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if idx := strings.Index(s, " (during:"); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	return s
}

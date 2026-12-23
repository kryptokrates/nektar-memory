package judgebridge

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// RulebookSchemaSummary holds the public/standard (Tier <= 25) schema of a Nektar Law Book
// for rendering read-only views (such as `<vault>/_nektar/ACTIVE_RULES.md`) without exposing Tier-80 secrets.
type RulebookSchemaSummary struct {
	Shard          string           `json:"shard"`
	MaxTier        int              `json:"maxTier"`
	ABoxRoot       string           `json:"aboxRoot"`
	RulesRoot      string           `json:"rulesRoot"`
	PolicyRoot     string           `json:"policyRoot,omitempty"`
	CurrentEpoch   uint64           `json:"currentEpoch"`
	FactCount      int              `json:"factCount"`
	RuleCount      int              `json:"ruleCount"`
	Predicates     []string         `json:"predicates,omitempty"`
	Prohibitions   []string         `json:"prohibitions,omitempty"`
	RequiredInputs []string         `json:"requiredInputs,omitempty"`
	RulesByTier    map[int][]string `json:"rulesByTier,omitempty"`
	SampleFacts    []string         `json:"sampleFacts,omitempty"`
}

// ListRulebookSchemas fetches all non-system Law Book schemas from the connected Immune System,
// strictly capped at maxTier (clamped to <= 25 so private Tier-80 facts/rules never touch disk).
func (c *Client) ListRulebookSchemas(ctx context.Context, maxTier int) ([]RulebookSchemaSummary, error) {
	if c == nil || !c.Configured() {
		return nil, nil
	}
	if maxTier <= 0 || maxTier > 25 {
		maxTier = 25
	}
	var listResp struct {
		Shards []string `json:"shards"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/v1/lawbooks", nil, &listResp); err != nil {
		return nil, err
	}
	var names []string
	for _, sh := range listResp.Shards {
		clean := strings.TrimSpace(sh)
		if clean == "" || strings.HasPrefix(clean, "__") {
			continue
		}
		names = append(names, clean)
	}
	sort.Strings(names)

	out := make([]RulebookSchemaSummary, 0, len(names))
	for _, sh := range names {
		var sc RulebookSchemaSummary
		path := fmt.Sprintf("/v1/lawbook/%s/schema?maxTier=%d", url.PathEscape(sh), maxTier)
		if err := c.doJSON(ctx, http.MethodGet, path, nil, &sc); err != nil {
			continue
		}
		if sc.Shard == "" {
			sc.Shard = sh
		}
		out = append(out, sc)
	}
	return out, nil
}

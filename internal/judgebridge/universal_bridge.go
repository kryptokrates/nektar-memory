package judgebridge

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

// FragmentReadRef identifies one recalled fragment checked in a single batched policy-gate round-trip.
type FragmentReadRef struct {
	Space  string
	Seq    int64
	Target string
}

// SuggestAndCreateRuleDraft sends a trusted policy-like note to nektar's POST /v1/ilang/typeahead
// (schema-validated UniversalRuleSpec) and, when a valid ready rule card comes back, queues it as
// a pending 1-click Confirm Draft via POST /v1/rules/drafts. It NEVER auto-activates rules.
func (c *Client) SuggestAndCreateRuleDraft(ctx context.Context, space, prose, actor string) (bool, error) {
	if c == nil || !c.Configured() {
		return false, nil
	}
	cleanProse := strings.TrimSpace(prose)
	if cleanProse == "" {
		return false, nil
	}
	sp := strings.TrimSpace(space)
	if sp == "" {
		sp = "personal"
	}
	var taResp struct {
		OK     bool   `json:"ok"`
		Status string `json:"status"`
		Card   *struct {
			Scope       string `json:"scope"`
			Space       string `json:"space"`
			ILangSource string `json:"ilangSource"`
			ReadyToSave bool   `json:"readyToSave"`
		} `json:"card"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/ilang/typeahead", map[string]any{
		"input":         cleanProse,
		"space":         sp,
		"preferLocalAi": true,
	}, &taResp); err != nil {
		return false, err
	}
	if !taResp.OK || taResp.Status != "card" || taResp.Card == nil || !taResp.Card.ReadyToSave || strings.TrimSpace(taResp.Card.ILangSource) == "" {
		return false, nil
	}
	draftShard := strings.TrimSpace(taResp.Card.Space)
	if draftShard == "" {
		draftShard = sp
	}
	var created struct {
		OK bool `json:"ok"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/rules/drafts", map[string]any{
		"shard":       draftShard,
		"space":       sp,
		"scope":       taResp.Card.Scope,
		"prose":       cleanProse,
		"ilangSource": taResp.Card.ILangSource,
		"draftedBy":   strings.TrimSpace(actor),
	}, &created); err != nil {
		return false, err
	}
	return created.OK, nil
}

// FilterReadableFragments evaluates `forbid_memory_op("read", ...)` across up to 32 recalled
// fragments per HTTP round-trip via POST /v1/adjudicate/batch (avoiding N sequential calls on Recall).
// Returns a map keyed by "space#seq" -> true for DENIED fragments; nil when policy gate is disabled.
func (c *Client) FilterReadableFragments(ctx context.Context, actor string, refs []FragmentReadRef) (map[string]bool, error) {
	if c == nil || len(refs) == 0 {
		return nil, nil
	}
	base, _, _, _, polShard, gateEnabled := c.snapshotTransport()
	if !gateEnabled {
		return nil, nil
	}
	if base == "" {
		return nil, fmt.Errorf("judgebridge: policy gate enabled but Judge URL is not configured (fail-closed)")
	}
	denied := make(map[string]bool)
	exportFalse := false
	for start := 0; start < len(refs); start += 32 {
		end := min(start+32, len(refs))
		chunk := refs[start:end]
		queries := make([]map[string]any, 0, len(chunk))
		for _, r := range chunk {
			tgt := strings.TrimSpace(r.Target)
			if tgt == "" {
				tgt = fmt.Sprintf("%s#%d", r.Space, r.Seq)
			}
			queries = append(queries, map[string]any{
				"queryAtom":            fmt.Sprintf(`allow_read(%q, %q, %q)`, actor, r.Space, tgt),
				"prohibitionQueryAtom": fmt.Sprintf(`forbid_memory_op("read", %q, %q, %q)`, actor, r.Space, tgt),
				"queryFacts":           []string{fmt.Sprintf(`req_memory_op("read", %q, %q, %q)`, actor, r.Space, tgt)},
			})
		}
		var batchResp struct {
			Results []struct {
				Verdict string `json:"verdict"`
			} `json:"results"`
		}
		payload := map[string]any{
			"shard":        polShard,
			"queries":      queries,
			"exportBundle": exportFalse,
		}
		if c.keyRing != nil {
			payload["keyRing"] = c.keyRing
		}
		if err := c.doJSON(ctx, http.MethodPost, "/v1/adjudicate/batch", payload, &batchResp); err != nil {
			return nil, fmt.Errorf("judgebridge: batched read policy gate failed closed: %w", err)
		}
		for i, r := range chunk {
			if i >= len(batchResp.Results) || strings.EqualFold(strings.TrimSpace(batchResp.Results[i].Verdict), "DENIED") {
				denied[fmt.Sprintf("%s#%d", r.Space, r.Seq)] = true
			}
		}
	}
	return denied, nil
}

package judgebridge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/kryptokrates/nektar-memory/internal/ilang"
)

var reBacktickSpan = regexp.MustCompile("`([^`\\r\\n]{3,120})`")

// ActiveLawPlan holds the deterministic Mangle ground provenance fact and rules compiled from a Memory Fragment.
type ActiveLawPlan struct {
	FactAtoms     []string `json:"factAtoms"`
	Rules         []string `json:"rules"`
	RuleHashes    []string `json:"ruleHashes"`
	TemplateKind  string   `json:"templateKind"`
	TargetPattern string   `json:"targetPattern"`
}

func quoteMangleLit(s string) string {
	clean := strings.ReplaceAll(s, `\`, `\\`)
	clean = strings.ReplaceAll(clean, `"`, `\"`)
	clean = strings.ReplaceAll(clean, "\n", " ")
	clean = strings.ReplaceAll(clean, "\r", " ")
	return `"` + clean + `"`
}

func computeLocalRuleHash(ruleText string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(ruleText)))
	return hex.EncodeToString(sum[:])
}

// CompileActiveLawClauses deterministically compiles a Memory Fragment (space#seq, HDP) into base Public-zone
// Mangle rules (`forbid_tool` + `forbid_memory_op`) backed by `law_source_fragment(space, seq, hdp)`.
func CompileActiveLawClauses(space string, seq int64, hdp, templateKind, targetPattern, rawText string) (*ActiveLawPlan, error) {
	sp := strings.TrimSpace(space)
	if sp == "" || seq <= 0 || strings.TrimSpace(hdp) == "" {
		return nil, errors.New("judgebridge: space, seq > 0, and fragment HDP are required")
	}
	tpl := strings.ToLower(strings.TrimSpace(templateKind))
	target := strings.TrimSpace(targetPattern)
	srcFact := fmt.Sprintf("law_source_fragment(%s, %d, %s)", quoteMangleLit(sp), seq, quoteMangleLit(strings.ToLower(strings.TrimSpace(hdp))))

	var rules []string
	switch tpl {
	case "forbid_cmd", "cmd", "shell":
		if target == "" {
			return nil, errors.New("judgebridge: target command pattern is required for forbid_cmd")
		}
		tpl = "forbid_cmd"
		rules = append(rules, fmt.Sprintf(
			`forbid_tool(P, "shell", T) :- req_tool(P, "shell", T), %s, :string:contains(T, %s).`,
			srcFact, quoteMangleLit(target),
		))
	case "forbid_write", "path", "freeze", "target":
		if target == "" {
			return nil, errors.New("judgebridge: target pattern is required for forbid_write")
		}
		tpl = "forbid_write"
		qTarget := quoteMangleLit(target)
		rules = append(rules,
			fmt.Sprintf(`forbid_tool(P, "file_write", T) :- req_tool(P, "file_write", T), %s, :string:contains(T, %s).`, srcFact, qTarget),
			fmt.Sprintf(`forbid_memory_op("write", A, %s, T) :- req_memory_op("write", A, %s, T), %s, :string:contains(T, %s).`, quoteMangleLit(sp), quoteMangleLit(sp), srcFact, qTarget),
		)
	case "mangle", "custom":
		clause, cErr := compileCustomMangleLawClause(target, rawText, srcFact)
		if cErr != nil {
			return nil, cErr
		}
		tpl = "mangle"
		rules = append(rules, clause)
	case "", "auto":
		targets, aErr := extractAutoLawTargets(target, rawText)
		if aErr != nil {
			return nil, aErr
		}
		tpl = "auto"
		target = targets[0]
		for _, t := range targets {
			qt := quoteMangleLit(t)
			rules = append(rules,
				fmt.Sprintf(`forbid_tool(P, "shell", T) :- req_tool(P, "shell", T), %s, :string:contains(T, %s).`, srcFact, qt),
				fmt.Sprintf(`forbid_tool(P, "file_write", T) :- req_tool(P, "file_write", T), %s, :string:contains(T, %s).`, srcFact, qt),
			)
		}
	default:
		return nil, fmt.Errorf("judgebridge: unsupported Active Law templateKind %q", templateKind)
	}

	hashes := make([]string, len(rules))
	for i, r := range rules {
		hashes[i] = computeLocalRuleHash(r)
	}
	return &ActiveLawPlan{
		FactAtoms:     []string{srcFact},
		Rules:         rules,
		RuleHashes:    hashes,
		TemplateKind:  tpl,
		TargetPattern: target,
	}, nil
}

func compileCustomMangleLawClause(target, rawText, srcFact string) (string, error) {
	clause := strings.TrimSpace(target)
	if clause == "" {
		clause = strings.TrimSpace(rawText)
	}
	if !strings.HasSuffix(clause, ".") || !strings.Contains(clause, ":-") {
		return "", errors.New("judgebridge: custom Mangle Active Law rule must contain ':-' and end with '.'")
	}
	if !strings.Contains(clause, "law_source_fragment(") {
		clause = strings.TrimSuffix(clause, ".") + ", " + srcFact + "."
	}
	return clause, nil
}

func extractAutoLawTargets(target, rawText string) ([]string, error) {
	if target != "" {
		return []string{target}, nil
	}
	var targets []string
	for _, b := range ilang.ParseDocumentBlocks(rawText) {
		if b.Parsed.Kind == "BOUNDARY" {
			if nv := strings.TrimSpace(b.Parsed.KV["never"]); nv != "" {
				targets = append(targets, nv)
			}
		}
	}
	if len(targets) == 0 {
		for _, m := range reBacktickSpan.FindAllStringSubmatch(rawText, 4) {
			if len(m) == 2 && strings.TrimSpace(m[1]) != "" {
				targets = append(targets, strings.TrimSpace(m[1]))
			}
		}
	}
	if len(targets) == 0 {
		return nil, errors.New("judgebridge: supply targetPattern (or include ::BOUNDARY / `backticked` command/target in fragment)")
	}
	return targets, nil
}

// CommitActiveLawRules commits fragment-compiled base Public-zone facts and forbid rules to target shards on `:18420`.
func (c *Client) CommitActiveLawRules(ctx context.Context, shards []string, plan *ActiveLawPlan) error {
	if c == nil || !c.Configured() {
		return errors.New("judgebridge: nektar Rules (:18420) is not reachable to arm Active Law gate")
	}
	if plan == nil || len(plan.Rules) == 0 {
		return errors.New("judgebridge: empty Active Law plan")
	}
	seen := make(map[string]bool)
	for _, rawSh := range shards {
		sh := strings.TrimSpace(rawSh)
		if sh == "" || seen[sh] {
			continue
		}
		seen[sh] = true
		if len(plan.FactAtoms) > 0 {
			if _, err := c.SyncFacts(ctx, SyncFactsRequest{Shard: sh, Tier: 0, Atoms: plan.FactAtoms}); err != nil {
				return err
			}
		}
		body := map[string]any{
			"shard":  sh,
			"tier":   0,
			"domain": "general",
			"rules":  plan.Rules,
		}
		var out map[string]any
		if err := c.doJSON(ctx, http.MethodPost, "/v1/lawbook/"+url.PathEscape(sh)+"/rules", body, &out); err != nil {
			return err
		}
	}
	return nil
}

// RevokeClearanceAndRotate revokes `clearance:<clearanceRoot>` in `:18420`'s RevocationSMT and rotates the shard GGM epoch.
func (c *Client) RevokeClearanceAndRotate(ctx context.Context, shard, clearanceRoot string) (uint64, string, error) {
	if c == nil || !c.Configured() {
		return 0, "", nil
	}
	var resp struct {
		NewEpoch          uint64 `json:"newEpoch"`
		RevocationSMTRoot string `json:"revocationSmtRoot"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/v1/clearances/revoke-rotate", map[string]any{
		"shard":         strings.TrimSpace(shard),
		"clearanceRoot": strings.ToLower(strings.TrimSpace(clearanceRoot)),
	}, &resp)
	if err != nil {
		return 0, "", err
	}
	return resp.NewEpoch, resp.RevocationSMTRoot, nil
}

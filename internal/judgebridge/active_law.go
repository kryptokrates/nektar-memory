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

func normalizeDoorIdent(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	var b strings.Builder
	lastUS := false
	for _, r := range s {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastUS = false
		} else if !lastUS && b.Len() > 0 {
			b.WriteByte('_')
			lastUS = true
		}
	}
	return strings.Trim(b.String(), "_")
}

// CompileActiveLawClauses deterministically compiles a Memory Fragment (space#seq, HDP) into base Public-zone
// Mangle rules (`forbid_tool`, `forbid_verb`, `forbid_door`, `forbid_memory_op`, `forbid_zone_export`) backed by `law_source_fragment(space, seq, hdp)`.
func CompileActiveLawClauses(space string, seq int64, hdp, templateKind, targetPattern, rawText string) (*ActiveLawPlan, error) {
	sp := strings.TrimSpace(space)
	if sp == "" || seq <= 0 || strings.TrimSpace(hdp) == "" {
		return nil, errors.New("judgebridge: space, seq > 0, and fragment HDP are required")
	}
	tpl := strings.ToLower(strings.TrimSpace(templateKind))
	target := strings.TrimSpace(targetPattern)
	srcFact := fmt.Sprintf("law_source_fragment(%s, %d, %s)", quoteMangleLit(sp), seq, quoteMangleLit(strings.ToLower(strings.TrimSpace(hdp))))
	qSp := quoteMangleLit(sp)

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
			fmt.Sprintf(`forbid_memory_op("write", A, %s, T) :- req_memory_op("write", A, %s, T), %s, :string:contains(T, %s).`, qSp, qSp, srcFact, qTarget),
		)
	case "forbid_read", "read", "file_read":
		if target == "" {
			return nil, errors.New("judgebridge: target path pattern is required for forbid_read")
		}
		tpl = "forbid_read"
		rules = append(rules, fmt.Sprintf(
			`forbid_tool(P, "file_read", T) :- req_tool(P, "file_read", T), %s, :string:contains(T, %s).`,
			srcFact, quoteMangleLit(target),
		))
	case "forbid_delete", "delete", "del":
		if target == "" {
			return nil, errors.New("judgebridge: target pattern is required for forbid_delete")
		}
		tpl = "forbid_delete"
		qTarget := quoteMangleLit(target)
		rules = append(rules,
			fmt.Sprintf(`forbid_verb(P, "DEL", T) :- req_verb(P, "DEL", T), %s, :string:contains(T, %s).`, srcFact, qTarget),
			fmt.Sprintf(`forbid_tool(P, C, T) :- req_tool(P, C, T), req_verb(P, "DEL", T), %s, :string:contains(T, %s).`, srcFact, qTarget),
		)
	case "forbid_network", "network", "domain", "url":
		if target == "" {
			return nil, errors.New("judgebridge: domain or URL pattern is required for forbid_network")
		}
		tpl = "forbid_network"
		rules = append(rules, fmt.Sprintf(
			`forbid_tool(P, "network", T) :- req_tool(P, "network", T), %s, :string:contains(T, %s).`,
			srcFact, quoteMangleLit(target),
		))
	case "forbid_mcp", "mcp":
		if target == "" {
			return nil, errors.New("judgebridge: MCP server or tool pattern is required for forbid_mcp")
		}
		tpl = "forbid_mcp"
		rules = append(rules, fmt.Sprintf(
			`forbid_tool(P, "mcp", T) :- req_tool(P, "mcp", T), %s, :string:contains(T, %s).`,
			srcFact, quoteMangleLit(target),
		))
	case "forbid_door", "door":
		doorID := normalizeDoorIdent(target)
		if doorID == "" {
			return nil, errors.New("judgebridge: Secret Door identifier is required for forbid_door")
		}
		tpl = "forbid_door"
		target = doorID
		qDoor := quoteMangleLit(doorID)
		rules = append(rules, fmt.Sprintf(
			`forbid_door(P, V, %s) :- door_request_verified(P, V, %s), %s.`,
			qDoor, qDoor, srcFact,
		))
	case "forbid_zone_export", "zone_export":
		maxTier := 0
		if strings.EqualFold(target, "context") || strings.EqualFold(target, "working_memory") || target == "25" {
			maxTier = 25
			target = "context"
		} else {
			target = "public"
		}
		tpl = "forbid_zone_export"
		rules = append(rules, fmt.Sprintf(
			`forbid_zone_export(A, %s, Tier) :- req_zone_export(A, %s, Tier), %s, :gt(Tier, %d).`,
			qSp, qSp, srcFact, maxTier,
		))
	case "forbid_untrusted_memory", "untrusted_memory":
		tpl = "forbid_untrusted_memory"
		memRules, normTarget, mErr := compileUntrustedMemoryClauses(qSp, srcFact, target)
		if mErr != nil {
			return nil, mErr
		}
		target = normTarget
		rules = append(rules, memRules...)
	case "mangle", "custom":
		clause, cErr := compileCustomMangleLawClause(target, rawText, srcFact)
		if cErr != nil {
			return nil, cErr
		}
		tpl = "mangle"
		rules = append(rules, clause)
	case "", "auto":
		autoRules, autoTarget, aErr := compileAutoLawFromFragment(srcFact, target, rawText)
		if aErr != nil {
			return nil, aErr
		}
		tpl = "auto"
		target = autoTarget
		rules = append(rules, autoRules...)
	default:
		return nil, fmt.Errorf("judgebridge: unsupported Rule templateKind %q", templateKind)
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

func compileUntrustedMemoryClauses(qSp, srcFact, rawTarget string) ([]string, string, error) {
	spec := strings.TrimSpace(rawTarget)
	if spec == "" {
		spec = "all"
	}
	opPart := strings.ToLower(spec)
	subPat := ""
	if before, after, ok := strings.Cut(spec, ":"); ok {
		opPart = strings.ToLower(strings.TrimSpace(before))
		subPat = strings.TrimSpace(after)
	}
	var ops []string
	switch opPart {
	case "write", "unseal", "export":
		ops = []string{opPart}
	case "all", "*":
		ops = []string{"write", "unseal", "export"}
		opPart = "all"
	default:
		return nil, "", fmt.Errorf("judgebridge: unsupported untrusted memory action %q (expected write|unseal|export|all)", opPart)
	}
	var out []string
	for _, op := range ops {
		qOp := quoteMangleLit(op)
		if subPat != "" {
			out = append(out, fmt.Sprintf(
				`forbid_memory_op(%s, A, %s, T) :- req_memory_op(%s, A, %s, T), untrusted_channel(A), %s, :string:contains(T, %s).`,
				qOp, qSp, qOp, qSp, srcFact, quoteMangleLit(subPat),
			))
		} else {
			out = append(out, fmt.Sprintf(
				`forbid_memory_op(%s, A, %s, T) :- req_memory_op(%s, A, %s, T), untrusted_channel(A), %s.`,
				qOp, qSp, qOp, qSp, srcFact,
			))
		}
	}
	norm := opPart
	if subPat != "" {
		norm = opPart + ":" + subPat
	}
	return out, norm, nil
}

func compileAutoLawFromFragment(srcFact, target, rawText string) ([]string, string, error) {
	if strings.TrimSpace(target) == "" {
		if structured, firstLabel := extractStructuredBoundaryRules(rawText, srcFact); len(structured) > 0 {
			return structured, firstLabel, nil
		}
	}
	targets, aErr := extractAutoLawTargets(target, rawText)
	if aErr != nil {
		return nil, "", aErr
	}
	var rules []string
	for _, t := range targets {
		qt := quoteMangleLit(t)
		rules = append(rules,
			fmt.Sprintf(`forbid_tool(P, "shell", T) :- req_tool(P, "shell", T), %s, :string:contains(T, %s).`, srcFact, qt),
			fmt.Sprintf(`forbid_tool(P, "file_write", T) :- req_tool(P, "file_write", T), %s, :string:contains(T, %s).`, srcFact, qt),
		)
	}
	return rules, targets[0], nil
}

func extractStructuredBoundaryRules(rawText, srcFact string) ([]string, string) {
	var out []string
	firstLabel := ""
	for _, b := range ilang.ParseDocumentBlocks(rawText) {
		if b.Parsed.Kind != "BOUNDARY" {
			continue
		}
		clause, label := compileOneBoundaryKV(b.Parsed.KV, srcFact)
		if clause == "" {
			continue
		}
		out = append(out, clause)
		if firstLabel == "" {
			firstLabel = label
		}
	}
	return out, firstLabel
}

func compileOneBoundaryKV(kv map[string]string, srcFact string) (string, string) {
	if door := normalizeDoorIdent(kv["door"]); door != "" {
		qDoor := quoteMangleLit(door)
		return fmt.Sprintf(`forbid_door(P, V, %s) :- door_request_verified(P, V, %s), %s.`, qDoor, qDoor, srcFact), "door:" + door
	}
	pat := strings.TrimSpace(firstNonEmptyKV(kv, "target_contains", "target_prefix", "target", "match"))
	if pat == "" {
		return "", ""
	}
	if tc := strings.ToLower(strings.TrimSpace(kv["tool"])); tc != "" {
		qTC := quoteMangleLit(tc)
		return fmt.Sprintf(`forbid_tool(P, %s, T) :- req_tool(P, %s, T), %s, :string:contains(T, %s).`, qTC, qTC, srcFact, quoteMangleLit(pat)), tc + ":" + pat
	}
	if vb := strings.ToUpper(strings.TrimSpace(kv["verb"])); vb != "" {
		qVB := quoteMangleLit(vb)
		return fmt.Sprintf(`forbid_verb(P, %s, T) :- req_verb(P, %s, T), %s, :string:contains(T, %s).`, qVB, qVB, srcFact, quoteMangleLit(pat)), vb + ":" + pat
	}
	return "", ""
}

func firstNonEmptyKV(kv map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(kv[k]); v != "" {
			return v
		}
	}
	return ""
}

func compileCustomMangleLawClause(target, rawText, srcFact string) (string, error) {
	clause := strings.TrimSpace(target)
	if clause == "" {
		clause = strings.TrimSpace(rawText)
	}
	if !strings.HasSuffix(clause, ".") || !strings.Contains(clause, ":-") {
		return "", errors.New("judgebridge: custom Mangle rule must contain ':-' and end with '.'")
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
		return errors.New("judgebridge: nektar Rules (:18420) is not reachable to arm Rule")
	}
	if plan == nil || len(plan.Rules) == 0 {
		return errors.New("judgebridge: empty Rule plan")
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

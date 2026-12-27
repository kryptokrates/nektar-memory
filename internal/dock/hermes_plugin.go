package dock

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type hermesHookEventSpec struct {
	event   string
	timeout int
}

var (
	hermesUnifiedHookEvents = []hermesHookEventSpec{
		{event: "pre_tool_call", timeout: 20},
		{event: "pre_llm_call", timeout: 5},
		{event: "post_tool_call", timeout: 10},
		{event: "on_session_end", timeout: 10},
	}
	hermesMemoryOnlyHookEvents = []hermesHookEventSpec{
		{event: "pre_llm_call", timeout: 5},
		{event: "post_tool_call", timeout: 10},
		{event: "on_session_end", timeout: 10},
	}
)

// resolveHermesShellHookCommand resolves the absolute forward-slash executable path and native
// Hermes shell-hook command string so `hermes hooks doctor` verifies `os.path.isfile` cleanly.
func resolveHermesShellHookCommand(hermesDir, mcpExe string) (absExe, hookCmd string, events []hermesHookEventSpec) {
	exe := sanitizeHermesMemoryExecutable(hermesDir, mcpExe)
	if !filepath.IsAbs(exe) {
		if looked, err := exec.LookPath(exe); err == nil && strings.TrimSpace(looked) != "" && (!isUnderTempDir(looked) || isUnderTempDir(hermesDir)) {
			exe = looked
		}
	}
	slashExe := filepath.ToSlash(strings.TrimSpace(exe))
	if isUnifiedNektarHookExe(slashExe) {
		return slashExe, quoteHookCommand(slashExe, "hook --client hermes"), hermesUnifiedHookEvents
	}
	return slashExe, quoteHookCommand(slashExe, "hook run --provider=hermes"), hermesMemoryOnlyHookEvents
}

func isNektarHermesHookCmd(cmd string) bool {
	low := strings.ToLower(strings.TrimSpace(cmd))
	if !strings.Contains(low, "nektar") {
		return false
	}
	return strings.Contains(low, "hook --client") ||
		strings.Contains(low, "hook -client") ||
		strings.Contains(low, "hook run --provider=") ||
		strings.Contains(low, " gate ") ||
		strings.HasSuffix(low, " gate")
}

// cleanLegacyHermesPlugins purges retired Python Hermes plugins (`plugins/nektar`, `plugins/nektar-memory`,
// `plugins/hermes-memory-nektar`) and obsolete `nektar.json` sidecars now that Hermes connects directly to Nektar.
func cleanLegacyHermesPlugins(hermesDir string, dry bool) (bool, []string) {
	var removed []string
	for _, rel := range []string{
		filepath.Join("plugins", "hermes-memory-nektar"),
		filepath.Join("plugins", "nektar-memory"),
		filepath.Join("plugins", "nektar"),
	} {
		dir := filepath.Join(hermesDir, rel)
		if !dirExists(dir) {
			continue
		}
		if !dry {
			_ = os.RemoveAll(dir)
		}
		removed = append(removed, dir)
	}
	legacyJSON := filepath.Join(hermesDir, "nektar.json")
	if fileExists(legacyJSON) {
		if !dry {
			_ = os.Remove(legacyJSON)
		}
		removed = append(removed, legacyJSON)
	}
	return len(removed) > 0, removed
}

// stripLegacyHermesPluginsAST removes retired "nektar" and "nektar-memory" entries from
// `plugins.enabled` and `plugins.disabled` in Hermes config.yaml while preserving user plugins.
func stripLegacyHermesPluginsAST(root *yaml.Node) {
	pIdx := yamlMapFind(root, "plugins")
	if pIdx < 0 || root.Content[pIdx].Kind != yaml.MappingNode {
		return
	}
	pmap := root.Content[pIdx]
	for _, listKey := range []string{"enabled", "disabled"} {
		removeYAMLSeqItem(pmap, listKey, "nektar-memory")
		removeYAMLSeqItem(pmap, listKey, "nektar")
		if idx := yamlMapFind(pmap, listKey); idx >= 0 && pmap.Content[idx].Kind == yaml.SequenceNode && len(pmap.Content[idx].Content) == 0 {
			yamlMapDelete(pmap, listKey)
		}
	}
	if len(pmap.Content) == 0 {
		yamlMapDelete(root, "plugins")
	}
}

func removeYAMLSeqItem(parent *yaml.Node, key, val string) {
	idx := yamlMapFind(parent, key)
	if idx < 0 || parent.Content[idx].Kind != yaml.SequenceNode {
		return
	}
	seq := parent.Content[idx]
	filtered := seq.Content[:0]
	for _, item := range seq.Content {
		if strings.TrimSpace(item.Value) != val {
			filtered = append(filtered, item)
		}
	}
	seq.Content = filtered
}

// wireHermesHooksAST merges or removes Nektar's native shell-hook entries under `hooks:` in Hermes config.yaml,
// preserving any user shell hooks or reserved sections (`output_spill`, `outbound`).
func wireHermesHooksAST(root *yaml.Node, hookCmd string, events []hermesHookEventSpec, remove bool) {
	hIdx := yamlMapFind(root, "hooks")
	if remove || strings.TrimSpace(hookCmd) == "" {
		if hIdx < 0 || root.Content[hIdx].Kind != yaml.MappingNode {
			return
		}
		pruneNektarHermesHooksMapAST(root.Content[hIdx])
		if len(root.Content[hIdx].Content) == 0 {
			yamlMapDelete(root, "hooks")
		}
		return
	}
	hmap := yamlEnsureSubMap(root, "hooks")
	pruneNektarHermesHooksMapAST(hmap)
	for _, sp := range events {
		seqIdx := yamlMapFind(hmap, sp.event)
		var seq *yaml.Node
		if seqIdx >= 0 && hmap.Content[seqIdx].Kind == yaml.SequenceNode {
			seq = hmap.Content[seqIdx]
		} else {
			seq = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
			yamlMapSet(hmap, sp.event, seq)
		}
		entry := yamlKVNode(
			"command", yamlQuotedStrNode(hookCmd),
			"timeout", yamlIntNode(sp.timeout),
		)
		seq.Content = append([]*yaml.Node{entry}, seq.Content...)
	}
}

func pruneNektarHermesHooksMapAST(hmap *yaml.Node) {
	if hmap == nil || hmap.Kind != yaml.MappingNode {
		return
	}
	var emptyKeys []string
	for i := 0; i+1 < len(hmap.Content); i += 2 {
		kNode := hmap.Content[i]
		vNode := hmap.Content[i+1]
		if kNode.Value == "output_spill" || kNode.Value == "outbound" || vNode.Kind != yaml.SequenceNode {
			continue
		}
		kept := vNode.Content[:0]
		for _, item := range vNode.Content {
			if item.Kind == yaml.MappingNode {
				if cIdx := yamlMapFind(item, "command"); cIdx >= 0 && isNektarHermesHookCmd(item.Content[cIdx].Value) {
					continue
				}
			}
			kept = append(kept, item)
		}
		vNode.Content = kept
		if len(vNode.Content) == 0 {
			emptyKeys = append(emptyKeys, kNode.Value)
		}
	}
	for _, k := range emptyKeys {
		yamlMapDelete(hmap, k)
	}
}

func hermesHooksConfiguredInYAML(cfgPath string) bool {
	raw, err := os.ReadFile(cfgPath) //nolint:gosec // user Hermes config.yaml
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return false
	}
	doc, err := parseYAMLDoc(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if err != nil || len(doc.Content) == 0 {
		return false
	}
	root := doc.Content[0]
	hIdx := yamlMapFind(root, "hooks")
	if hIdx < 0 || root.Content[hIdx].Kind != yaml.MappingNode {
		return false
	}
	hmap := root.Content[hIdx]
	for i := 0; i+1 < len(hmap.Content); i += 2 {
		vNode := hmap.Content[i+1]
		if vNode.Kind != yaml.SequenceNode {
			continue
		}
		for _, item := range vNode.Content {
			if item.Kind == yaml.MappingNode {
				if cIdx := yamlMapFind(item, "command"); cIdx >= 0 && isNektarHermesHookCmd(item.Content[cIdx].Value) {
					return true
				}
			}
		}
	}
	return false
}

func finishRemovedHermesAllowlist(allowPath string, raw []byte, root map[string]any, kept []any, prevCount int, dry bool) (bool, string, error) {
	if len(kept) == prevCount {
		return false, allowPath, nil
	}
	if len(kept) == 0 && len(root) <= 1 {
		if dry {
			return true, allowPath, nil
		}
		if !fileExists(allowPath) {
			return false, allowPath, nil
		}
		return true, allowPath, os.Remove(allowPath)
	}
	root["approvals"] = kept
	changed, wErr := writeSortedAllowlistJSON(allowPath, raw, root, dry)
	return changed, allowPath, wErr
}

// syncHermesHooksAllowlist pre-seeds or cleans Nektar's `(event, command)` pairs in
// `<hermesDir>/shell-hooks-allowlist.json` so Hermes CLI, TUI, Desktop, and Gateway run hooks without interactive prompts.
func syncHermesHooksAllowlist(hermesDir, absExe, hookCmd string, events []hermesHookEventSpec, dry, remove bool) (bool, string, error) {
	allowPath := filepath.Join(hermesDir, "shell-hooks-allowlist.json")
	raw, err := os.ReadFile(allowPath) //nolint:gosec // user Hermes shell-hooks-allowlist.json
	if err != nil && !os.IsNotExist(err) {
		return false, allowPath, err
	}
	if remove && len(bytes.TrimSpace(raw)) == 0 {
		return false, allowPath, nil
	}
	root := make(map[string]any)
	if len(bytes.TrimSpace(raw)) > 0 {
		_ = json.Unmarshal(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}), &root)
	}
	existing, _ := root["approvals"].([]any)
	var kept []any
	prevByEvent := make(map[string]map[string]any)
	for _, it := range existing {
		m, ok := it.(map[string]any)
		if !ok {
			kept = append(kept, it)
			continue
		}
		cmd, _ := m["command"].(string)
		ev, _ := m["event"].(string)
		if isNektarHermesHookCmd(cmd) {
			if cmd == hookCmd && ev != "" {
				prevByEvent[ev] = m
			}
			continue
		}
		kept = append(kept, m)
	}
	if remove {
		return finishRemovedHermesAllowlist(allowPath, raw, root, kept, len(existing), dry)
	}

	mtime := pythonCompatibleMtimeISO(absExe)
	nowISO := formatPythonUTCISO(time.Now().UTC())
	for _, sp := range events {
		approvedAt := nowISO
		if prev, ok := prevByEvent[sp.event]; ok {
			prevMtime, _ := prev["script_mtime_at_approval"].(string)
			if prevApproved, okA := prev["approved_at"].(string); okA && prevApproved != "" && prevMtime == mtime {
				approvedAt = prevApproved
			}
		}
		entry := map[string]any{
			"approved_at":              approvedAt,
			"command":                  hookCmd,
			"event":                    sp.event,
			"script_mtime_at_approval": nil,
		}
		if mtime != "" {
			entry["script_mtime_at_approval"] = mtime
		}
		kept = append(kept, entry)
	}
	root["approvals"] = kept
	changed, wErr := writeSortedAllowlistJSON(allowPath, raw, root, dry)
	return changed, allowPath, wErr
}

func writeSortedAllowlistJSON(dst string, prevRaw []byte, doc map[string]any, dry bool) (bool, error) {
	keys := make([]string, 0, len(doc))
	for k := range doc {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return false, err
	}
	out = append(out, '\n')
	if bytes.Equal(bytes.TrimPrefix(prevRaw, []byte{0xEF, 0xBB, 0xBF}), out) {
		return false, nil
	}
	if dry {
		return true, nil
	}
	return true, writeFileAtomic(dst, out, 0o600)
}

func pythonCompatibleMtimeISO(exePath string) string {
	p := strings.TrimSpace(exePath)
	if p == "" {
		return ""
	}
	st, err := os.Stat(filepath.FromSlash(p))
	if err != nil || st.IsDir() {
		return ""
	}
	// Match Python `datetime.fromtimestamp(os.path.getmtime(path), tz=UTC).isoformat().replace("+00:00", "Z")`.
	secFloat := float64(st.ModTime().UnixNano()) / 1e9
	usec := int64(math.RoundToEven(secFloat * 1e6))
	return formatPythonUTCISO(time.UnixMicro(usec).UTC())
}

func formatPythonUTCISO(t time.Time) string {
	u := t.UTC().Round(time.Microsecond)
	if u.Nanosecond() == 0 {
		return u.Format("2006-01-02T15:04:05Z")
	}
	return u.Format("2006-01-02T15:04:05.000000Z")
}

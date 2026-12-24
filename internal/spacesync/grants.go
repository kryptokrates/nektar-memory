package spacesync

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
)

const kindClientSpaceGrant = "client-space-grant"

// ClientSpaceGrant restricts one docked AI client (e.g. "claude-code", "cursor", "hermes")
// to an explicit allowlist of Memory Spaces. An absent or empty Spaces slice means all
// non-paused working Spaces remain accessible (default behavior).
type ClientSpaceGrant struct {
	ClientID  string   `json:"clientId"`
	Spaces    []string `json:"spaces"`
	UpdatedAt int64    `json:"updatedAt"`
}

// NormalizeGrantClientID maps raw MCP/hook client labels to canonical agent IDs.
// Returns "" for human owner/CLI/system callers, which are never Space-restricted.
func NormalizeGrantClientID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if idx := strings.LastIndexByte(s, ':'); idx >= 0 && idx+1 < len(s) {
		if s[:idx] != "import" {
			s = s[idx+1:]
		}
	}
	switch s {
	case "owner", "local", "cli", "tui", "system", "nektar", "nektar-tui":
		return ""
	case "claude", "claude_code", "claudecode":
		return "claude-code"
	case "codex-cli":
		return "codex"
	case "gemini-cli":
		return "gemini"
	case "hermes-agent":
		return "hermes"
	default:
		return s
	}
}

// ListClientSpaceGrants replays per-agent Space restrictions from __policies__ fragments.
func ListClientSpaceGrants(db *store.DB) map[string]ClientSpaceGrant {
	out := make(map[string]ClientSpaceGrant)
	if db == nil {
		return out
	}
	frags, err := db.ListFragments(memengine.PoliciesShard)
	if err != nil {
		return out
	}
	for _, f := range frags {
		if f.Forgotten || len(f.Data) == 0 {
			continue
		}
		var env struct {
			Kind  string           `json:"kind"`
			Grant ClientSpaceGrant `json:"grant"`
		}
		if json.Unmarshal(f.Data, &env) != nil || env.Kind != kindClientSpaceGrant || env.Grant.ClientID == "" {
			continue
		}
		if len(env.Grant.Spaces) == 0 {
			delete(out, env.Grant.ClientID)
		} else {
			out[env.Grant.ClientID] = env.Grant
		}
	}
	return out
}

// SetClientSpaceGrant appends a signed client-space-grant fragment to __policies__
// (empty spaces clears the restriction for clientID).
func SetClientSpaceGrant(ctx context.Context, eng *memengine.Service, clientID string, spaces []string) (ClientSpaceGrant, error) {
	if eng == nil {
		return ClientSpaceGrant{}, errors.New("spacesync: engine unavailable")
	}
	normID := NormalizeGrantClientID(clientID)
	if normID == "" {
		return ClientSpaceGrant{}, errors.New("spacesync: valid agent clientId is required")
	}
	seen := make(map[string]bool, len(spaces))
	clean := make([]string, 0, len(spaces))
	for _, sp := range spaces {
		t := strings.TrimSpace(sp)
		if t == "" || t == "*" {
			continue
		}
		key := strings.ToLower(t)
		if !seen[key] {
			seen[key] = true
			clean = append(clean, t)
		}
	}
	sort.Strings(clean)
	g := ClientSpaceGrant{ClientID: normID, Spaces: clean, UpdatedAt: time.Now().Unix()}
	if _, _, err := eng.CommitSystemAuditRecord(ctx, memengine.PoliciesShard, kindClientSpaceGrant, map[string]any{
		"kind": kindClientSpaceGrant, "grant": g,
	}, false); err != nil {
		return ClientSpaceGrant{}, err
	}
	return g, nil
}

// ClientAllowsSpace reports whether clientID is permitted to read/write space.
func ClientAllowsSpace(db *store.DB, clientID, space string, ownerView bool) bool {
	if ownerView || db == nil {
		return true
	}
	normID := NormalizeGrantClientID(clientID)
	if normID == "" {
		return true
	}
	g, restricted := ListClientSpaceGrants(db)[normID]
	if !restricted || len(g.Spaces) == 0 {
		return true
	}
	want := strings.ToLower(strings.TrimSpace(space))
	for _, allowed := range g.Spaces {
		if strings.ToLower(strings.TrimSpace(allowed)) == want {
			return true
		}
	}
	return false
}

// FilterClientAllowedSpaces filters candidate Spaces against clientID's configured grant.
func FilterClientAllowedSpaces(db *store.DB, clientID string, ownerView bool, spaces []string) []string {
	if ownerView || db == nil || len(spaces) == 0 {
		return spaces
	}
	normID := NormalizeGrantClientID(clientID)
	if normID == "" {
		return spaces
	}
	g, restricted := ListClientSpaceGrants(db)[normID]
	if !restricted || len(g.Spaces) == 0 {
		return spaces
	}
	allowSet := make(map[string]bool, len(g.Spaces))
	for _, sp := range g.Spaces {
		allowSet[strings.ToLower(strings.TrimSpace(sp))] = true
	}
	out := make([]string, 0, len(spaces))
	for _, sp := range spaces {
		if allowSet[strings.ToLower(strings.TrimSpace(sp))] {
			out = append(out, sp)
		}
	}
	return out
}

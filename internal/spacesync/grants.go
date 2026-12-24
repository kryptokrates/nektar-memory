package spacesync

import (
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/store"
)

const kvDockClientSpaceGrants = "dock:client_space_grants:v1"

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

// ListClientSpaceGrants returns all configured per-agent Space restrictions keyed by canonical clientId.
func ListClientSpaceGrants(db *store.DB) map[string]ClientSpaceGrant {
	out := make(map[string]ClientSpaceGrant)
	if db == nil {
		return out
	}
	var saved map[string]ClientSpaceGrant
	if ok, err := db.GetJSON(kvDockClientSpaceGrants, &saved); err == nil && ok {
		for k, v := range saved {
			if len(v.Spaces) > 0 {
				out[k] = v
			}
		}
	}
	return out
}

// SetClientSpaceGrant persists or clears (when spaces is empty) the Space allowlist for clientID.
func SetClientSpaceGrant(db *store.DB, clientID string, spaces []string) (ClientSpaceGrant, error) {
	if db == nil {
		return ClientSpaceGrant{}, errors.New("spacesync: db unavailable")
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
	grants := ListClientSpaceGrants(db)
	now := time.Now().Unix()
	if len(clean) == 0 {
		delete(grants, normID)
		if err := db.SetJSON(kvDockClientSpaceGrants, grants); err != nil {
			return ClientSpaceGrant{}, err
		}
		return ClientSpaceGrant{ClientID: normID, Spaces: []string{}, UpdatedAt: now}, nil
	}
	g := ClientSpaceGrant{ClientID: normID, Spaces: clean, UpdatedAt: now}
	grants[normID] = g
	if err := db.SetJSON(kvDockClientSpaceGrants, grants); err != nil {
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

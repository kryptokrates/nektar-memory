package uisurface

import (
	"net/http"
	"strings"
)

// IsTrustedOwnerUIClient reports whether caller identifies a local interactive owner UI session
// (as opposed to an external agent like "hermes", "claude-code", or an arbitrary caller header).
func IsTrustedOwnerUIClient(caller string) bool {
	switch strings.ToLower(strings.TrimSpace(caller)) {
	case "", "owner", "owner:obsidian", "owner:desktop", "owner:hermes", "owner:ui":
		return true
	default:
		return false
	}
}

// InferOwnerRPCClient returns the explicit X-Nektar-Client header or infers a loopback owner UI origin.
func InferOwnerRPCClient(r *http.Request) string {
	if r == nil {
		return "owner"
	}
	if raw := strings.TrimSpace(r.Header.Get("X-Nektar-Client")); raw != "" {
		return raw
	}
	orig := strings.ToLower(strings.TrimSpace(r.Header.Get("Origin")))
	switch {
	case strings.HasPrefix(orig, "app://obsidian.md"):
		return "owner:obsidian"
	case strings.Contains(orig, ":18420") || strings.Contains(orig, ":18430"):
		return "owner:desktop"
	}
	return "owner"
}

func isReservedOwnerAlias(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	if IsTrustedOwnerUIClient(low) {
		return true
	}
	switch low {
	case "human", "local", "cli", "system", "nektar":
		return true
	}
	return strings.HasPrefix(low, "owner") || strings.HasPrefix(low, "human")
}

// EffectiveMCPClientID derives the authenticated MCP caller ID, never letting ClientInfo.Name elevate to owner.
func EffectiveMCPClientID(clientID, sessionName string) string {
	cid := strings.TrimSpace(clientID)
	if cid != "" && !strings.EqualFold(cid, "mcp") && !strings.EqualFold(cid, "http") {
		return cid
	}
	if name := strings.TrimSpace(sessionName); name != "" {
		if isReservedOwnerAlias(name) {
			return "mcp:" + strings.ToLower(name)
		}
		return name
	}
	if cid != "" {
		return cid
	}
	return "mcp"
}

// ResolveHTTPMemoryCaller resolves canonical clientID & UI owner status without honoring spoofed owner headers.
func ResolveHTTPMemoryCaller(headerClient, fallbackClient string, verifiedOwner bool) (string, bool) {
	hdr := strings.TrimSpace(headerClient)
	if verifiedOwner && IsTrustedOwnerUIClient(hdr) {
		return "owner", true
	}
	if isReservedOwnerAlias(hdr) {
		hdr = "http"
	}
	fb := strings.TrimSpace(fallbackClient)
	if !verifiedOwner && isReservedOwnerAlias(fb) {
		fb = ""
	}
	if hdr != "" {
		return hdr, false
	}
	if fb != "" {
		return fb, false
	}
	return "http", false
}

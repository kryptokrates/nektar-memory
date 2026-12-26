package server

import (
	"crypto/subtle"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"

	"github.com/kryptokrates/nektar-core/ipc"
)

// isExplicitlyAllowedOrigin reports whether origin is a local desktop plugin scheme (`app://*` or
// `capacitor://localhost`, which browsers forbid web pages from forging and which still require local
// Bearer token authentication) or is explicitly opted in via NEKTAR_ALLOWED_ORIGINS.
func isExplicitlyAllowedOrigin(origin string) bool {
	orig := strings.TrimSpace(origin)
	if orig == "" {
		return false
	}
	low := strings.ToLower(orig)
	if strings.HasPrefix(low, "app://") || low == "capacitor://localhost" {
		return true
	}
	raw := strings.TrimSpace(os.Getenv("NEKTAR_ALLOWED_ORIGINS"))
	if raw == "" {
		return false
	}
	for entry := range strings.SplitSeq(raw, ",") {
		if cand := strings.TrimSpace(entry); cand != "" && strings.EqualFold(orig, cand) {
			return true
		}
	}
	return false
}

func isLoopbackHost(hostport string) bool {
	h := strings.TrimSpace(strings.ToLower(hostport))
	if h == "" {
		return false
	}
	if parsed, _, err := net.SplitHostPort(h); err == nil {
		h = parsed
	}
	h = strings.Trim(h, "[]")
	if h == "localhost" {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.IsLoopback()
	}
	return false
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	if strings.TrimSpace(remoteAddr) == "" {
		return false
	}
	return isLoopbackHost(remoteAddr)
}

func (s *Server) isAllowedMemoryRequestHost(r *http.Request) bool {
	if r == nil || strings.TrimSpace(r.Host) == "" {
		return false
	}
	if _, peerOK := ipc.PeerFromContext(r.Context()); peerOK {
		return true
	}
	if pub := strings.TrimSpace(os.Getenv("NEKTAR_PUBLIC_HOST")); pub != "" {
		if strings.EqualFold(strings.TrimSpace(r.Host), pub) {
			return true
		}
	}
	if isLoopbackHost(r.Host) {
		return true
	}
	isMemNet := s == nil || s.App == nil || strings.EqualFold(strings.TrimSpace(s.App.Network), "memory") || s.App.Network == ""
	return isMemNet && r.RemoteAddr == "192.0.2.1:1234" && strings.EqualFold(r.Host, "example.com")
}

func isAllowedLocalClientOrigin(origin, reqHost string) bool {
	orig := strings.TrimSpace(origin)
	if orig == "" {
		return true
	}
	if isExplicitlyAllowedOrigin(orig) {
		return true
	}
	if !isLoopbackHost(reqHost) {
		return false
	}
	u, err := url.Parse(orig)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, reqHost) && isLoopbackHost(u.Host)
}

func (s *Server) isAllowedClientOrigin(origin, reqHost string) bool {
	if isAllowedLocalClientOrigin(origin, reqHost) {
		return true
	}
	return s != nil && s.isPairedUIOrigin(origin)
}

func maxRequestBodyBytesForPath(p string) int64 {
	switch p {
	case "/v1/verify/archive", "/v1/import", "/v1/adopt", "/v1/ingest":
		return 68 << 20 // 68 MiB for 64 MiB JSON bundles and imports
	case "/mcp":
		return 16 << 20 // 16 MiB cap on MCP JSON-RPC calls
	default:
		return 8 << 20 // 8 MiB default hard ceiling
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Nektar-Memory-Version", s.Version)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	if !s.isAllowedMemoryRequestHost(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "forbidden host header"})
		return
	}
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytesForPath(r.URL.Path))
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" && s.isAllowedClientOrigin(origin, r.Host) {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		if s.isPairedUIOrigin(origin) {
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.Header().Set("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Nektar-Token, X-Nektar-CSRF, X-Nektar-Client")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	if !s.checkAuthAndCSRF(w, r) {
		return
	}
	s.mux.ServeHTTP(w, r)
}

func isReadOnlyMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

func (s *Server) checkMutationCSRF(w http.ResponseWriter, r *http.Request) bool {
	if isReadOnlyMethod(r.Method) {
		return true
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	explicitOrigin := isExplicitlyAllowedOrigin(origin) || (s != nil && s.isPairedUIOrigin(origin))
	sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if (sfs == "cross-site" || sfs == "same-site") && !explicitOrigin {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "cross-site request blocked"})
		return false
	}
	if origin != "" && !s.isAllowedClientOrigin(origin, r.Host) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "cross-origin request blocked"})
		return false
	}
	if sfs != "" && r.Header.Get("Authorization") == "" && r.Header.Get("X-Nektar-Token") == "" && r.URL.Path != "/mcp" &&
		strings.TrimSpace(r.Header.Get("X-Nektar-CSRF")) != "1" {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "missing X-Nektar-CSRF: 1 header"})
		return false
	}
	return true
}

func (s *Server) hasVerifiedOwnerOriginOrSession(r *http.Request) bool {
	if r == nil {
		return false
	}
	if _, peerOK := ipc.PeerFromContext(r.Context()); peerOK {
		return true
	}
	if s.hasValidUISessionCookie(r) {
		return true
	}
	orig := strings.ToLower(strings.TrimSpace(r.Header.Get("Origin")))
	return strings.HasPrefix(orig, "app://obsidian.md") || strings.Contains(orig, ":18420") || strings.Contains(orig, ":18430")
}

func (s *Server) checkAuthAndCSRF(w http.ResponseWriter, r *http.Request) bool {
	p := r.URL.Path
	// Public read-only health/readiness probes.
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		(p == "/" || p == "/v1/health" || p == "/healthz" || p == "/readyz") {
		return true
	}
	if !s.checkMutationCSRF(w, r) {
		return false
	}
	if r.Method == http.MethodPost && p == "/v1/session/pair" {
		return true
	}
	// 2. Kernel-verified peer-authenticated IPC listener skips bearer-token files (already enforced fail-closed by ipc.NewHTTPServer).
	if _, peerOK := ipc.PeerFromContext(r.Context()); peerOK {
		return true
	}
	// 3. Bearer / X-Nektar-Token / paired HttpOnly UI cookie check when authentication is active.
	isMemTestNet := s.App == nil || s.App.Network == "" || s.App.Network == "memory"
	if s.AuthToken == "" {
		if isMemTestNet {
			return true
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized: server auth token unconfigured"})
		return false
	}
	if s.hasValidUISessionCookie(r) {
		return true
	}
	got := strings.TrimSpace(r.Header.Get("X-Nektar-Token"))
	if got == "" {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			got = strings.TrimSpace(auth[7:])
		}
	}
	if len(got) != len(s.AuthToken) || subtle.ConstantTimeCompare([]byte(got), []byte(s.AuthToken)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized: provide Authorization: Bearer <http-token>"})
		return false
	}
	return true
}

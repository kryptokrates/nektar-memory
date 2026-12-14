package gitremote

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// RemoteTarget describes the parsed destination of a `nektar://` Git remote URL.
type RemoteTarget struct {
	RawURL string `json:"rawUrl"`
	Space  string `json:"space"`
	HubURL string `json:"hubUrl,omitempty"` // empty => local-first (plus optional NEKTAR_HUB_URLS replication)
}

// ParseRemoteURL parses standard RFC-007 Git remote URLs:
//   - `nektar://my-brain`                   -> local Space "my-brain" (offline-ready, 0-sat default)
//   - `nektar://hub.nektar.run/my-brain`    -> local Space "my-brain" + explicit HTTPS LightBSV Hub
//   - `nektar+http://127.0.0.1:18420/brain` -> local Space "brain" + explicit HTTP Hub (dev/test)
//   - `nektar+https://hub.example/brain`    -> local Space "brain" + explicit HTTPS Hub
func ParseRemoteURL(rawURL string) (*RemoteTarget, error) {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return nil, errors.New("gitremote: empty remote URL")
	}
	scheme := "nektar"
	hubScheme := "https"
	switch {
	case strings.HasPrefix(s, "nektar+http://"):
		scheme = "nektar+http"
		hubScheme = "http"
	case strings.HasPrefix(s, "nektar+https://"):
		scheme = "nektar+https"
		hubScheme = "https"
	case strings.HasPrefix(s, "nektar://"):
		scheme = "nektar"
		hubScheme = "https"
	default:
		return nil, fmt.Errorf("gitremote: unsupported scheme in %q (expected nektar://<space>)", rawURL)
	}

	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("gitremote: parse URL %q: %w", rawURL, err)
	}
	host := strings.TrimSpace(u.Host)
	path := strings.Trim(strings.TrimSpace(u.Path), "/")

	if scheme == "nektar" && path == "" {
		if host == "" {
			return nil, errors.New("gitremote: missing space name in nektar://<space>")
		}
		return &RemoteTarget{
			RawURL: s,
			Space:  sanitizeSpace(host),
		}, nil
	}
	if host == "" || path == "" {
		return nil, fmt.Errorf("gitremote: %s URL requires both host and space path (%s://<host>/<space>)", scheme, scheme)
	}
	return &RemoteTarget{
		RawURL: s,
		Space:  sanitizeSpace(path),
		HubURL: hubScheme + "://" + host,
	}, nil
}

func sanitizeSpace(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, ".git")
	return s
}

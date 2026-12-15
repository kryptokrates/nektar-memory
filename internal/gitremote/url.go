package gitremote

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// RemoteTarget describes the parsed destination of a `nektar://` Git remote URL.
type RemoteTarget struct {
	RawURL       string `json:"rawUrl"`
	Space        string `json:"space"`
	HubURL       string `json:"hubUrl,omitempty"`       // empty => local-first (plus optional NEKTAR_HUB_URLS replication)
	ChirpRootHex string `json:"chirpRootHex,omitempty"` // optional pinned 64-hex CHIRP root (`nektar://<hub>/<space>@<root>`)
}

// ParseRemoteURL parses standard RFC-007 Git remote URLs:
//   - `nektar://my-brain`                          -> local Space "my-brain" (offline-ready, 0-sat default)
//   - `nektar://hub.nektar.run/my-brain`           -> Space "my-brain" + explicit HTTPS LightBSV Hub
//   - `nektar://hub.nektar.run/my-brain@<64-hex>`  -> Space "my-brain" + explicit HTTPS Hub + pinned CHIRP root
//   - `nektar+http://127.0.0.1:18420/brain`        -> Space "brain" + explicit HTTP Hub (dev/test)
//   - `nektar+https://hub.example/brain`           -> Space "brain" + explicit HTTPS Hub
func ParseRemoteURL(rawURL string) (*RemoteTarget, error) {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return nil, errors.New("gitremote: empty remote URL")
	}
	var scheme, hubScheme string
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
		space, rootHex, err := splitSpaceAndRoot(host)
		if err != nil {
			return nil, err
		}
		return &RemoteTarget{
			RawURL:       s,
			Space:        space,
			ChirpRootHex: rootHex,
		}, nil
	}
	if host == "" || path == "" {
		return nil, fmt.Errorf("gitremote: %s URL requires both host and space path (%s://<host>/<space>)", scheme, scheme)
	}
	space, rootHex, err := splitSpaceAndRoot(path)
	if err != nil {
		return nil, err
	}
	return &RemoteTarget{
		RawURL:       s,
		Space:        space,
		HubURL:       hubScheme + "://" + host,
		ChirpRootHex: rootHex,
	}, nil
}

func splitSpaceAndRoot(raw string) (string, string, error) {
	s := sanitizeSpace(raw)
	if space, root, hasAt := strings.Cut(s, "@"); hasAt {
		space = sanitizeSpace(space)
		root = strings.ToLower(strings.TrimSpace(root))
		if space == "" {
			return "", "", fmt.Errorf("gitremote: empty space name in %q", raw)
		}
		if len(root) != 64 {
			return "", "", fmt.Errorf("gitremote: invalid CHIRP root pin %q (expected 64-hex SHA-256)", root)
		}
		for _, ch := range root {
			if ch < '0' || (ch > '9' && ch < 'a') || ch > 'f' {
				return "", "", fmt.Errorf("gitremote: invalid hex character in CHIRP root pin %q", root)
			}
		}
		return space, root, nil
	}
	return s, "", nil
}

func sanitizeSpace(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, ".git")
	return s
}

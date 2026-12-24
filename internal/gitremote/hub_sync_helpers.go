package gitremote

import (
	"github.com/kryptokrates/nektar-memory/internal/service"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/sysutil"
)

func hubHTTPClient(app *service.App) *http.Client {
	netName := ""
	if app != nil {
		netName = app.Network
	}
	if hc := sysutil.SafeHTTPClientForNetwork(netName, 20*time.Second); hc != nil {
		return hc
	}
	return &http.Client{Timeout: 20 * time.Second}
}

func collectCandidateHubs(primary string) []string {
	primary = strings.TrimRight(strings.TrimSpace(primary), "/")
	if primary == "" {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	add := func(raw string) {
		u := strings.TrimRight(strings.TrimSpace(raw), "/")
		if u == "" || seen[u] {
			return
		}
		seen[u] = true
		out = append(out, u)
	}
	add(primary)
	for part := range strings.SplitSeq(os.Getenv("NEKTAR_HUB_URLS"), ",") {
		add(part)
	}
	return out
}

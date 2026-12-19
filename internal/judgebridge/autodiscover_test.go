package judgebridge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestAutoDiscoverCandidateForRespectsIsolationAndOverrides(t *testing.T) {
	t.Setenv("NEKTAR_NO_JUDGE_AUTODISCOVER", "")
	t.Setenv("NEKTAR_ISOLATED_DAEMON", "")

	// Temp dirs and memory network must stay 100% hermetic.
	if got := AutoDiscoverCandidateFor("", "main", t.TempDir(), false); got != "" {
		t.Fatalf("expected temp dataDir to disable auto-discover, got %q", got)
	}
	if got := AutoDiscoverCandidateFor("", "memory", "", false); got != "" {
		t.Fatalf("expected memory network to disable auto-discover, got %q", got)
	}
	if got := AutoDiscoverCandidateFor("off", "main", "", false); got != "" {
		t.Fatalf("expected explicit 'off' to disable auto-discover, got %q", got)
	}
	if got := AutoDiscoverCandidateFor("http://127.0.0.1:19999", "main", "", false); got != "" {
		t.Fatalf("expected explicit URL not to need auto-discover candidate, got %q", got)
	}

	// Non-temp operator paths enable loopback auto-discovery on the matching network port.
	fakeProdMain := filepath.Join(string(filepath.Separator), "var", "lib", "nektar-memory", "main")
	if got := AutoDiscoverCandidateFor("", "main", fakeProdMain, false); got != "http://127.0.0.1:18420" {
		t.Fatalf("expected mainnet loopback Judge URL, got %q", got)
	}
	if got := AutoDiscoverCandidateFor("", "testnet", fakeProdMain, false); got != "http://127.0.0.1:18430" {
		t.Fatalf("expected testnet loopback Judge URL, got %q", got)
	}
}

func TestClientHotPairsWhenLoopbackJudgeBecomesHealthy(t *testing.T) {
	healthy := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/health" && healthy {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"version":"0.4.0","network":"main"}`))
			return
		}
		http.Error(w, "starting", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	cli := New(Config{
		AutoDiscoverCandidate: srv.URL,
		Network:               "memory",
	})
	if cli.Configured() {
		t.Fatal("expected Configured() false while Judge returns 503")
	}

	// Reset negative-cache timestamp and flip Judge healthy -> hot-pairs without restart.
	healthy = true
	cli.mu.Lock()
	cli.lastAutoProbe = cli.lastAutoProbe.Add(-autoDiscoverRetryTTL - 1)
	cli.mu.Unlock()

	if !cli.Configured() {
		t.Fatal("expected Configured() true once loopback Judge becomes healthy")
	}
	st := cli.Health(context.Background())
	if !st.Connected || st.BaseURL != srv.URL {
		t.Fatalf("expected connected Judge status at %s, got %+v", srv.URL, st)
	}
}

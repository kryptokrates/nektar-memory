package hooks

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRuledOutPreHookBudgetAndDedup(t *testing.T) {
	durable := []string{
		"[RULED OUT #12] Redis cache — broke billing (use SQLite)",
		"[RULED OUT #15] GraphQL — added 200ms latency",
		"[RULED OUT #19] Shared mutex — caused deadlock on restart",
		"[RULED OUT #22] Fourth card — should drop",
	}
	ephemeral := []string{
		"[billing.go] Redis cache (during: fix retries)",
		"[api.go] Retry loop (during: timeout)",
	}
	merged := MergeRuledOutAndSessionDeadEnds(durable, ephemeral, MaxRuledOutHookBytes)
	if len(merged) > MaxRuledOutHookCards {
		t.Fatalf("expected <= %d lines, got %d: %v", MaxRuledOutHookCards, len(merged), merged)
	}
	if !strings.Contains(merged[0], "Redis cache") {
		t.Fatalf("expected durable card first, got %v", merged)
	}
	total := 0
	for _, ln := range merged {
		total += len(ln) + 2
	}
	if total > MaxRuledOutHookBytes {
		t.Fatalf("expected <= %d bytes, got %d: %v", MaxRuledOutHookBytes, total, merged)
	}

	notes := []PrefetchNote{{Space: "nektar", Seq: 1, Text: strings.Repeat("x", 1550)}}
	out := FormatInjectedContextWithDeadEnds(notes, merged)
	if len(out) > MaxInjectedContextBytes {
		t.Fatalf("expected total injected context <= %d B, got %d B", MaxInjectedContextBytes, len(out))
	}
}

func TestDaemonHTTPBackendSearchRuledOutWarnings(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/spaces/nektar/ruled-out" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":        true,
			"hookLines": []string{"[RULED OUT #7] Redis cache — broke billing"},
		})
	}))
	defer ts.Close()
	b := &DaemonHTTPBackend{BaseURL: ts.URL, HTTP: ts.Client()}
	lines, err := b.SearchRuledOutWarnings(context.Background(), "nektar", "redis", 3)
	if err != nil || len(lines) != 1 || !strings.Contains(lines[0], "Redis cache") {
		t.Fatalf("unexpected lines=%v err=%v", lines, err)
	}
}

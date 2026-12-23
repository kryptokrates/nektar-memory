package judgebridge

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestSyncStatusAndTriggerHandleNestedStatusEnvelope(t *testing.T) {
	ctx := context.Background()
	var paired atomic.Bool
	var nowHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/sync/status":
			// Match nektar's nested {"ok":true,"status":{"paired":...}} envelope (without top-level paired).
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true,
				"status": map[string]any{
					"paired":  paired.Load(),
					"running": paired.Load(),
				},
			})
		case "/v1/sync/now":
			nowHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "triggered": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL})

	st, err := c.SyncStatus(ctx)
	if err != nil {
		t.Fatalf("SyncStatus unpaired: %v", err)
	}
	if p, ok := st["paired"].(bool); !ok || p {
		t.Fatalf("expected top-level paired=false, got %#v", st["paired"])
	}
	if _, err := c.TriggerPairedSync(ctx); !errors.Is(err, ErrSyncNotPaired) {
		t.Fatalf("expected ErrSyncNotPaired when unpaired, got %v", err)
	}
	if nowHits.Load() != 0 {
		t.Fatalf("expected 0 /v1/sync/now calls while unpaired, got %d", nowHits.Load())
	}

	paired.Store(true)
	st2, err := c.SyncStatus(ctx)
	if err != nil {
		t.Fatalf("SyncStatus paired: %v", err)
	}
	if p, ok := st2["paired"].(bool); !ok || !p {
		t.Fatalf("expected top-level paired=true, got %#v", st2["paired"])
	}
	res, err := c.TriggerPairedSync(ctx)
	if err != nil {
		t.Fatalf("TriggerPairedSync paired: %v", err)
	}
	if res["triggered"] != true || nowHits.Load() != 1 {
		t.Fatalf("expected triggered=true with 1 /v1/sync/now call, got %#v hits=%d", res, nowHits.Load())
	}
}

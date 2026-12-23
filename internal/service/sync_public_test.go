package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
)

func TestSyncPublicSpaceOnlyExportsLevelZero(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	var pushedBodies []string
	var pushedTiers []int

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/facts") {
			var body struct {
				Tier  int      `json:"tier"`
				Path  string   `json:"path"`
				Atoms []string `json:"atoms"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			pushedTiers = append(pushedTiers, body.Tier)
			pushedBodies = append(pushedBodies, body.Path+" "+strings.Join(body.Atoms, " "))
			mu.Unlock()
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "seq": 1})
	}))
	defer ts.Close()

	app := openTestMemoryApp(t)
	app.Judge = judgebridge.New(judgebridge.Config{BaseURL: ts.URL, Network: "memory"})

	// 1. Space with only Working Memory + Locked Vault -> PublicCount=0, nothing pushed!
	if _, err := app.Remember(ctx, "owner", memengine.RememberInput{
		Shard: "private-only", Path: "notes/work.md", Text: "PRIVATE-WORK-SECRET", Level: 25,
	}); err != nil {
		t.Fatalf("Remember private: %v", err)
	}
	// Reset slices because autoSyncRememberedNoteToJudge may have fired during Remember.
	mu.Lock()
	pushedBodies = nil
	pushedTiers = nil
	mu.Unlock()

	res0, err := app.SyncPublicSpaceToJudge(ctx, "private-only")
	if err != nil {
		t.Fatalf("SyncPublicSpaceToJudge(private-only): %v", err)
	}
	if res0.PublicCount != 0 || res0.Synced != 0 || len(pushedBodies) != 0 {
		t.Fatalf("expected 0 synced for private-only space, got res=%+v pushed=%+v", res0, pushedBodies)
	}

	// 2. Mixed Space -> ONLY Public (level 0) note is synced, strictly at Tier 0!
	for _, n := range []memengine.RememberInput{
		{Shard: "mixed/faq", Path: "public.md", Text: "PUBLIC-ANSWER-OK", Public: true, Level: 0},
		{Shard: "mixed/faq", Path: "work.md", Text: "PRIVATE-WORK-NEVER", Level: 25},
		{Shard: "mixed/faq", Path: "vault.md", Text: "LOCKED-VAULT-NEVER", Level: memengine.LockedNoteLevel},
	} {
		if _, err := app.Remember(ctx, "owner", n); err != nil {
			t.Fatalf("Remember %s: %v", n.Path, err)
		}
	}
	// Reset slices because autoSyncRememberedNoteToJudge may have fired during Remember.
	mu.Lock()
	pushedBodies = nil
	pushedTiers = nil
	mu.Unlock()

	res1, err := app.SyncPublicSpaceToJudge(ctx, "mixed/faq")
	if err != nil {
		t.Fatalf("SyncPublicSpaceToJudge(mixed/faq): %v", err)
	}
	if res1.PublicCount != 1 || res1.Synced != 1 || res1.Shard != "mixed-faq" {
		t.Fatalf("unexpected sync result: %+v", res1)
	}
	joined := strings.Join(pushedBodies, "\n")
	if !strings.Contains(joined, "PUBLIC-ANSWER-OK") {
		t.Fatalf("expected public note synced, got %q", joined)
	}
	if strings.Contains(joined, "PRIVATE-WORK-NEVER") || strings.Contains(joined, "LOCKED-VAULT-NEVER") {
		t.Fatalf("SECURITY FAILURE: non-Public content leaked during sync-public: %q", joined)
	}
	for _, tier := range pushedTiers {
		if tier != 0 {
			t.Fatalf("expected strictly Tier 0 sync, got tier %d", tier)
		}
	}
}

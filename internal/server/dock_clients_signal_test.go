package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/kryptokrates/nektar-memory/internal/dock"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func TestDockClientsMergesLastSeenAndVerifiedHealth(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	fakeHome := filepath.Join(tmp, "home")
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)

	// Dock claude into fakeHome so Health can transition from "configured" -> "verified".
	res := dock.Apply(dock.Options{Home: fakeHome, ExePath: "nektar-memory"}, []string{"claude"})
	if len(res) == 0 || res[0].Error != "" {
		t.Fatalf("dock claude failed: %+v", res)
	}

	app, err := service.Open(ctx, service.Config{
		Network: "memory",
		DataDir: filepath.Join(tmp, "data"),
	})
	if err != nil {
		t.Fatalf("open app: %v", err)
	}
	defer func() { _ = app.Close() }()

	if err := app.Index.UpsertSessionCapsule(ctx, memindex.SessionCapsule{
		SessionID:   "sig-1",
		Client:      "claude-code",
		Space:       "proj",
		PromptGoal:  "verify signal merge",
		UpdatedUnix: time.Now().Add(-1 * time.Minute).Unix(),
	}); err != nil {
		t.Fatalf("upsert capsule: %v", err)
	}

	srv := New(app, "1.2.1")
	req := httptest.NewRequest(http.MethodGet, "/v1/dock/clients", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/dock/clients status=%d body=%s", rec.Code, rec.Body.String())
	}

	var payload struct {
		Clients []dock.ClientStatus `json:"clients"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	var found *dock.ClientStatus
	for i := range payload.Clients {
		if payload.Clients[i].ID == "claude" {
			found = &payload.Clients[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("claude missing from /v1/dock/clients response")
	}
	if found.LastSeenAt <= 0 || found.Calls != 1 {
		t.Fatalf("expected LastSeenAt > 0 and Calls=1, got %+v", found)
	}
	if found.Docked && len(found.Issues) == 0 && found.Health != "verified" {
		t.Fatalf("expected docked claude with signal and no issues to have health=verified, got %q (issues=%v)", found.Health, found.Issues)
	}
}

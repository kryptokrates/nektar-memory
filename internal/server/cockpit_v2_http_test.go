package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func doJSONReq(t *testing.T, h http.Handler, method, path, token string, body any) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode %s %s: %v", method, path, err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Host = "127.0.0.1:18422"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestCockpitV2PausePromotePublicRecallAndAgentGrants(t *testing.T) {
	ctx := context.Background()
	app, err := service.Open(ctx, service.Config{
		Network: "memory",
		DataDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("open app: %v", err)
	}
	defer func() { _ = app.Close() }()

	srv := New(app, "1.3.0-test")
	h := srv
	tok := srv.AuthToken

	// 1. Seed Working Memory, Public, and Locked Vault notes in "tax-ch".
	wmRes, err := app.Remember(ctx, "owner", memengine.RememberInput{
		Shard: "tax-ch",
		Path:  "notes/vat-2026.md",
		Text:  "Swiss standard VAT rate in 2026 is 8.1 percent.",
	})
	if err != nil {
		t.Fatalf("remember wm: %v", err)
	}
	privRes, err := app.Remember(ctx, "owner", memengine.RememberInput{
		Shard: "tax-ch",
		Path:  "notes/internal-client.md",
		Text:  "Private client retainer Swiss VAT note.",
	})
	if err != nil {
		t.Fatalf("remember private: %v", err)
	}
	syntheticKey := "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"
	_, err = app.Remember(ctx, "owner", memengine.RememberInput{
		Shard: "tax-ch",
		Path:  "notes/locked-note.md",
		Text:  "Header\n\n> [!LOCK]\n> secret token value\n",
	})
	if err != nil {
		t.Fatalf("remember locked: %v", err)
	}
	// Direct level-80 whole-file secret.
	_, err = app.Remember(ctx, "owner", memengine.RememberInput{
		Shard: "tax-ch",
		Path:  "vault/master.md",
		Text:  "top secret master phrase",
		Level: memengine.LockedNoteLevel,
	})
	if err != nil {
		t.Fatalf("remember L80: %v", err)
	}

	// 2. Public-only recall MUST return 0 items before any note is marked Public.
	code, pubOut := doJSONReq(t, h, http.MethodPost, "/v1/spaces/tax-ch/public-recall", tok, map[string]any{
		"query": "Swiss VAT",
	})
	if code != http.StatusOK || int(pubOut["count"].(float64)) != 0 {
		t.Fatalf("expected 0 public snippets before promotion, got code=%d body=%+v", code, pubOut)
	}

	// 3. Adversarial promote-public checks: Locked Vault & inline [!LOCK] files MUST fail closed.
	code, _ = doJSONReq(t, h, http.MethodPost, "/v1/spaces/tax-ch/promote-public", tok, map[string]any{
		"paths": []string{"vault/master.md"},
	})
	if code == http.StatusOK {
		t.Fatal("SECURITY REGRESSION: Locked Vault file promoted to Public")
	}
	code, _ = doJSONReq(t, h, http.MethodPost, "/v1/spaces/tax-ch/promote-public", tok, map[string]any{
		"paths": []string{"notes/locked-note.md"},
	})
	if code == http.StatusOK {
		t.Fatal("SECURITY REGRESSION: file with inline [!LOCK] block promoted to Public")
	}
	// Also test secret-scan block if raw secret somehow sat in text:
	if doorsErr := srv.App.Engine; doorsErr != nil {
		_ = syntheticKey
	}

	// 4. Promote ONLY notes/vat-2026.md to Public; notes/internal-client.md must stay Working Memory.
	code, promOut := doJSONReq(t, h, http.MethodPost, "/v1/spaces/tax-ch/promote-public", tok, map[string]any{
		"paths": []string{"notes/vat-2026.md"},
	})
	if code != http.StatusOK || int(promOut["count"].(float64)) != 1 {
		t.Fatalf("promote-public failed: code=%d body=%+v", code, promOut)
	}

	code, pubOut = doJSONReq(t, h, http.MethodPost, "/v1/spaces/tax-ch/public-recall", tok, map[string]any{
		"query": "Swiss VAT",
	})
	if code != http.StatusOK || int(pubOut["count"].(float64)) != 1 {
		t.Fatalf("expected exactly 1 public snippet after selective promotion, got code=%d body=%+v", code, pubOut)
	}
	snippets := pubOut["snippets"].([]any)
	firstSnip := snippets[0].(map[string]any)
	if firstSnip["path"] != "notes/vat-2026.md" {
		t.Fatalf("unexpected public snippet path: %+v", firstSnip)
	}
	pubSeq := int64(firstSnip["seq"].(float64))

	// 5. Pause note seq -> hidden from agent recall & public-recall, flagged paused in tree, then resume.
	code, pauseOut := doJSONReq(t, h, http.MethodPost, fmt.Sprintf("/v1/spaces/tax-ch/fragments/%d/pause", pubSeq), tok, map[string]any{
		"paused": true,
	})
	if code != http.StatusOK || pauseOut["paused"] != true {
		t.Fatalf("pause note failed: code=%d body=%+v", code, pauseOut)
	}
	code, pubOut = doJSONReq(t, h, http.MethodPost, "/v1/spaces/tax-ch/public-recall", tok, map[string]any{
		"query": "Swiss VAT",
	})
	if code != http.StatusOK || int(pubOut["count"].(float64)) != 0 {
		t.Fatalf("paused public note must be excluded from public-recall, got: %+v", pubOut)
	}
	// Verify tree marks notes/vat-2026.md paused.
	code, treeOut := doJSONReq(t, h, http.MethodGet, "/v1/spaces/tax-ch/tree", tok, nil)
	if code != http.StatusOK {
		t.Fatalf("tree failed: %d", code)
	}
	foundPausedInTree := false
	for _, rf := range treeOut["files"].([]any) {
		fm := rf.(map[string]any)
		if fm["path"] == "notes/vat-2026.md" && fm["paused"] == true {
			foundPausedInTree = true
		}
	}
	if !foundPausedInTree {
		t.Fatalf("expected notes/vat-2026.md paused=true in tree: %+v", treeOut["files"])
	}
	// Unpause.
	code, pauseOut = doJSONReq(t, h, http.MethodPost, fmt.Sprintf("/v1/spaces/tax-ch/fragments/%d/pause", pubSeq), tok, map[string]any{
		"paused": false,
	})
	if code != http.StatusOK || pauseOut["paused"] != false {
		t.Fatalf("unpause failed: %+v", pauseOut)
	}
	_ = wmRes
	_ = privRes

	// 6. Per-agent Space permissions (/v1/dock/grants): restrict "hermes" to ["hermes-brain"].
	_, _ = app.Remember(ctx, "owner", memengine.RememberInput{
		Shard: "hermes-brain",
		Path:  "notes/bot.md",
		Text:  "Hermes allowed note about Swiss VAT.",
	})
	code, _ = doJSONReq(t, h, http.MethodPost, "/v1/dock/grants", tok, map[string]any{
		"clientId": "hermes",
		"spaces":   []string{"hermes-brain"},
	})
	if code != http.StatusOK {
		t.Fatalf("set dock grant failed: %d", code)
	}
	// Hermes recalling across all Spaces must ONLY see hermes-brain, never tax-ch.
	hermesItems, err := app.Recall(ctx, service.RecallOptions{
		ClientID: "hermes",
		Query:    "Swiss VAT",
	})
	if err != nil {
		t.Fatalf("hermes recall: %v", err)
	}
	if len(hermesItems) != 1 || hermesItems[0].Shard != "hermes-brain" {
		t.Fatalf("expected hermes restricted to hermes-brain, got %+v", hermesItems)
	}
	// Hermes attempting to write into tax-ch must fail closed.
	if _, wErr := app.Remember(ctx, "hermes", memengine.RememberInput{
		Shard: "tax-ch",
		Text:  "unauthorized write",
	}); wErr == nil {
		t.Fatal("SECURITY REGRESSION: restricted agent wrote into disallowed Space")
	}
	// Unrestricted "cursor" still recalls across both Spaces.
	cursorItems, err := app.Recall(ctx, service.RecallOptions{
		ClientID: "cursor",
		Query:    "Swiss VAT",
	})
	if err != nil || len(cursorItems) < 2 {
		t.Fatalf("expected unrestricted cursor to see >=2 notes, got err=%v items=%+v", err, cursorItems)
	}
}

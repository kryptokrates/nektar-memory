package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/kryptokrates/nektar-memory/internal/service"
)

func TestOfflineILangHTTPEndpoints(t *testing.T) {
	ctx := context.Background()
	app, err := service.Open(ctx, service.Config{
		DataDir:  filepath.Join(t.TempDir(), "mem"),
		Network:  "memory",
		InMemory: true,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	srv := New(app, "0.2.0")

	// 1. GET /v1/ilang/manifest
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/ilang/manifest", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /v1/ilang/manifest = %d: %s", w.Code, w.Body.String())
	}

	// 2. GET /v1/ilang/lookup?q=READ
	w2 := httptest.NewRecorder()
	srv.ServeHTTP(w2, httptest.NewRequest(http.MethodGet, "/v1/ilang/lookup?q=READ&limit=3", nil))
	if w2.Code != http.StatusOK || !bytes.Contains(w2.Body.Bytes(), []byte(`"READ"`)) {
		t.Fatalf("GET /v1/ilang/lookup = %d: %s", w2.Code, w2.Body.String())
	}

	// 3. POST /v1/ilang/fv5
	vecBody, _ := json.Marshal(map[string]any{
		"vector": map[string]float64{
			"int": 0.9, "cap": 0.9, "csq": 0.9, "rel": 0.9, "cer": 0.9,
			"aut": 0.2, "rev": 0.9, "evd": 0.9, "sov": 0.9, "ine": 0.9, "ext": 0.9,
		},
	})
	w3 := httptest.NewRecorder()
	srv.ServeHTTP(w3, httptest.NewRequest(http.MethodPost, "/v1/ilang/fv5", bytes.NewReader(vecBody)))
	if w3.Code != http.StatusOK || !bytes.Contains(w3.Body.Bytes(), []byte(`"mode":"M6"`)) {
		t.Fatalf("POST /v1/ilang/fv5 = %d: %s", w3.Code, w3.Body.String())
	}

	// 4. POST /v1/judge/policy-gate toggles RequireJudgeGate at runtime and persists to DB.
	gateOnBody, _ := json.Marshal(map[string]any{"enabled": true, "policyShard": "finance"})
	w4 := httptest.NewRecorder()
	srv.ServeHTTP(w4, httptest.NewRequest(http.MethodPost, "/v1/judge/policy-gate", bytes.NewReader(gateOnBody)))
	if w4.Code != http.StatusOK || !bytes.Contains(w4.Body.Bytes(), []byte(`"policyGate":true`)) || !bytes.Contains(w4.Body.Bytes(), []byte(`"policyShard":"finance"`)) {
		t.Fatalf("POST /v1/judge/policy-gate (on) = %d: %s", w4.Code, w4.Body.String())
	}
	if !app.Judge.PolicyGateEnabled() || app.Judge.PolicyShard() != "finance" {
		t.Fatalf("expected runtime PolicyGateEnabled=true shard=finance, got %v %q", app.Judge.PolicyGateEnabled(), app.Judge.PolicyShard())
	}

	gateOffBody, _ := json.Marshal(map[string]any{"enabled": false})
	w5 := httptest.NewRecorder()
	srv.ServeHTTP(w5, httptest.NewRequest(http.MethodPost, "/v1/judge/policy-gate", bytes.NewReader(gateOffBody)))
	if w5.Code != http.StatusOK || !bytes.Contains(w5.Body.Bytes(), []byte(`"policyGate":false`)) {
		t.Fatalf("POST /v1/judge/policy-gate (off) = %d: %s", w5.Code, w5.Body.String())
	}
	if app.Judge.PolicyGateEnabled() {
		t.Fatalf("expected PolicyGateEnabled=false after toggle off")
	}
}

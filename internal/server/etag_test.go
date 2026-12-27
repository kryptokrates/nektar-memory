package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMemoryServerHeldETagShortCircuits304(t *testing.T) {
	s := New(nil, "test-etag")
	s.mux.HandleFunc("GET /v1/test-etag-json", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"payload": strings.Repeat("nektar-event-driven-etag-", 20),
		})
	})

	req1 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18422/v1/test-etag-json", nil)
	rec1 := httptest.NewRecorder()
	s.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec1.Code, rec1.Body.String())
	}
	etag := rec1.Header().Get("ETag")
	if etag == "" {
		t.Fatal("expected strong ETag header on JSON GET >= 256 bytes from nektar-memory")
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18422/v1/test-etag-json", nil)
	req2.Header.Set("If-None-Match", etag)
	rec2 := httptest.NewRecorder()
	s.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified with matching If-None-Match, got %d", rec2.Code)
	}
	if rec2.Body.Len() != 0 {
		t.Fatalf("expected empty body on 304, got %d bytes", rec2.Body.Len())
	}
}

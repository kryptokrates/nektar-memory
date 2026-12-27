package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
)

func TestCreateAndListEmptyProjectSpace(t *testing.T) {
	_, ts, _ := openTestUXServer(t)

	// Invalid names must fail closed with 400.
	for _, bad := range []string{"", "../escape", "__system", "brain"} {
		raw, _ := json.Marshal(map[string]string{"name": bad})
		resp, err := http.Post(ts.URL+"/v1/spaces", "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("POST invalid space %q: %v", bad, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid space %q, got %d", bad, resp.StatusCode)
		}
	}

	// Create a brand-new empty project space and confirm GET /v1/spaces immediately lists it.
	createBody, _ := json.Marshal(map[string]string{"name": "project/billing"})
	respCreate, err := http.Post(ts.URL+"/v1/spaces", "application/json", bytes.NewReader(createBody))
	if err != nil {
		t.Fatalf("POST /v1/spaces: %v", err)
	}
	_ = respCreate.Body.Close()
	if respCreate.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 creating project/billing, got %d", respCreate.StatusCode)
	}

	respList, err := http.Get(ts.URL + "/v1/spaces")
	if err != nil {
		t.Fatalf("GET /v1/spaces: %v", err)
	}
	defer func() { _ = respList.Body.Close() }()
	if respList.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 listing spaces, got %d", respList.StatusCode)
	}
	var payload struct {
		Spaces []struct {
			Repo      string `json:"repo"`
			State     string `json:"state"`
			NoteCount int    `json:"noteCount"`
		} `json:"spaces"`
	}
	if err := json.NewDecoder(respList.Body).Decode(&payload); err != nil {
		t.Fatalf("decode /v1/spaces: %v", err)
	}
	foundNew := false
	foundPersonal := false
	for _, s := range payload.Spaces {
		if s.Repo == "project/billing" {
			foundNew = true
			if s.State != "active" || s.NoteCount != 0 {
				t.Fatalf("unexpected project/billing summary: %+v", s)
			}
		}
		if s.Repo == "personal" {
			foundPersonal = true
		}
	}
	if !foundNew {
		t.Fatalf("expected newly created empty space project/billing in /v1/spaces, got %+v", payload.Spaces)
	}
	if !foundPersonal {
		t.Fatalf("expected personal space in /v1/spaces, got %+v", payload.Spaces)
	}
}

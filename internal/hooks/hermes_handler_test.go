package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	memory "github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/extract"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

type stubHermesBackend struct {
	notes      []PrefetchNote
	lastClient string
	lastQuery  string
	traces     []memory.AppendTraceInput
	capsules   []memindex.SessionCapsule
}

func (s *stubHermesBackend) ResolveSpaceForCWD(_ string) string { return "project/nektar" }
func (s *stubHermesBackend) ClientPolicy(_ context.Context, _ string) (bool, bool, func(string) bool) {
	return false, true, nil
}
func (s *stubHermesBackend) Prefetch(_ context.Context, req PrefetchRequest) (*PrefetchResponse, error) {
	s.lastClient = req.ClientID
	s.lastQuery = req.Query
	return &PrefetchResponse{Notes: s.notes}, nil
}
func (s *stubHermesBackend) AppendTrace(_ context.Context, in memory.AppendTraceInput) (*memory.AppendTraceResult, error) {
	s.traces = append(s.traces, in)
	return &memory.AppendTraceResult{TransitionHash: "deadbeef"}, nil
}
func (s *stubHermesBackend) SaveDirectives(_ context.Context, _, _ string, dirs []extract.ExtractedDirective, _ string) (int, error) {
	return len(dirs), nil
}
func (s *stubHermesBackend) CaptureSession(_ context.Context, cap memindex.SessionCapsule) error {
	s.capsules = append(s.capsules, cap)
	return nil
}

func TestServeHermesHookEventPreLLMAndPostTool(t *testing.T) {
	b := &stubHermesBackend{
		notes: []PrefetchNote{
			{Space: "project/nektar", Seq: 7, Class: "decision", Text: "Use MemoryPacket + KeyRing for fragment licensing."},
		},
	}

	// 1. Hermes v1.0.8 native shell-hook wire shape puts user_message inside `extra.user_message`
	// and expects `{"context": "..."}` on stdout.
	prePayload := `{"hook_event_name":"pre_llm_call","tool_name":null,"tool_input":null,"session_id":"hermes-sess-1","cwd":"C:/repo","profile":"default","extra":{"user_message":"How does fragment licensing work?","is_first_turn":true}}`
	req := httptest.NewRequest(http.MethodPost, "/v1/hooks/event?provider=hermes&event=pre_llm_call", strings.NewReader(prePayload))
	rec := httptest.NewRecorder()
	ServeEventHTTP(rec, req, b)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}
	var preOut map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &preOut); err != nil {
		t.Fatalf("invalid JSON from ServeEventHTTP: %v (%s)", err, rec.Body.String())
	}
	ctxText, _ := preOut["context"].(string)
	if !strings.Contains(ctxText, "MemoryPacket") || !strings.Contains(ctxText, "project/nektar#7") {
		t.Fatalf("expected Hermes pre_llm_call context injection, got %q", ctxText)
	}
	if b.lastClient != "hermes" || !strings.Contains(b.lastQuery, "fragment licensing") {
		t.Fatalf("unexpected prefetch request: client=%q query=%q", b.lastClient, b.lastQuery)
	}

	// 2. Hermes post_tool_call records trace + session capsule and emits clean `{}` observer output.
	postPayload := `{"hook_event_name":"post_tool_call","tool_name":"terminal","tool_input":{"command":"go test ./..."},"session_id":"hermes-sess-1","cwd":"C:/repo","extra":{"result":"{\"output\":\"PASS\"}","duration_ms":42}}`
	var cliOut bytes.Buffer
	handled, err := TryRunHermesCLI(context.Background(), b, []string{"run", "--provider=hermes"}, strings.NewReader(postPayload), &cliOut)
	if err != nil || !handled {
		t.Fatalf("expected TryRunHermesCLI handled=true err=nil, got handled=%v err=%v", handled, err)
	}
	if strings.TrimSpace(cliOut.String()) != "{}" {
		t.Fatalf("expected `{}` on post_tool_call, got %q", cliOut.String())
	}
	if len(b.traces) < 2 {
		t.Fatalf("expected both pre_llm_call and post_tool_call traces, got %d", len(b.traces))
	}
}

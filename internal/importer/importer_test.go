package importer

import (
	"archive/zip"
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	memory "github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
)

func newTestImportMemory(t *testing.T) *memory.Service {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	port, err := chain.Open(ctx, chain.Config{Network: "memory", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = port.Close() })
	mem, err := memory.New(db, port, bstack.NewGroupRegistry(), bstack.NewMemoryObjectStore(), memory.Config{})
	if err != nil {
		t.Fatal(err)
	}
	return mem
}

func buildInMemoryZIP(t *testing.T, files map[string]string) *zip.Reader {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return zr
}

func TestClaudeZIPSelectiveFastReadAndZIPSlipDefense(t *testing.T) {
	zr := buildInMemoryZIP(t, map[string]string{
		"memories.json":      `[{"conversations_memory":"- Prefer concise Go error wrapping\n- Never use CGO in core binaries"}]`,
		"projects.json":      `[{"name":"Mercury Sync","prompt_template":"# Protocol\nUse LightBSV blogs + bstore CHIRP.","docs":[{"file_name":"spec.md","content":"# Auth\nRequire mutual BRC-104 handshakes."}]}]`,
		"conversations.json": `[{"name":"chat","chat_messages":[{"sender":"human","text":"Remember: CHAT_SKIPPED_BY_DEFAULT"}]}]`,
	})
	fmtKind, err := SniffZIPFormat(zr)
	if err != nil || fmtKind != FormatClaudeZIP {
		t.Fatalf("expected FormatClaudeZIP, got %q err=%v", fmtKind, err)
	}
	notes, _, err := ParseClaudeZIP(zr, false)
	if err != nil || len(notes) < 4 {
		t.Fatalf("ParseClaudeZIP(includeChats=false) failed: count=%d err=%v", len(notes), err)
	}
	for _, n := range notes {
		if strings.Contains(n.Text, "CHAT_SKIPPED_BY_DEFAULT") {
			t.Fatal("conversations.json must be skipped unless --include-chats is set")
		}
	}
	withChats, _, err := ParseClaudeZIP(zr, true)
	if err != nil || len(withChats) <= len(notes) {
		t.Fatalf("expected includeChats=true to extract human chat directive, got %d vs %d (err=%v)", len(withChats), len(notes), err)
	}

	slipZR := buildInMemoryZIP(t, map[string]string{
		"../../etc/memories.json": `[]`,
	})
	if _, err := SniffZIPFormat(slipZR); err == nil {
		t.Fatal("expected ZIP-slip traversal path to fail closed")
	}
}

func TestChatGPTShardedZIPReconstructsActiveCurrentNodeBranchOnly(t *testing.T) {
	secretTok := "sk-proj-" + strings.Repeat("K4m5N6p7", 6)
	shard0 := `[{
		"title": "Architecture Session",
		"current_node": "node-b2",
		"mapping": {
			"root": {"id": "root", "parent": "", "message": {
				"author": {"role": "system"},
				"content": {"content_type": "user_editable_context", "user_profile": "Principal distributed systems engineer", "user_instructions": "Always cite primary specs"}
			}},
			"node-a1": {"id": "node-a1", "parent": "root", "message": {
				"author": {"role": "user"},
				"content": {"content_type": "text", "parts": ["Remember: ABANDONED_REGENERATED_BRANCH_DO_NOT_IMPORT"]}
			}},
			"node-b1": {"id": "node-b1", "parent": "root", "message": {
				"author": {"role": "user"},
				"content": {"content_type": "text", "parts": ["Remember: always verify SPV block headers with dual witnesses"]}
			}},
			"node-b2": {"id": "node-b2", "parent": "node-b1", "message": {
				"author": {"role": "assistant"},
				"recipient": "bio",
				"content": {"content_type": "text", "parts": ["User rotation token is ` + secretTok + `"]}
			}}
		}
	}]`
	shard1 := `[{
		"title": "Shard 2",
		"current_node": "n1",
		"mapping": {
			"n1": {"id": "n1", "parent": "", "message": {
				"author": {"role": "user"},
				"content": {"content_type": "text", "parts": ["DECISION: split multi-device sync into v0.2.1 fast-follow"]}
			}}
		}
	}]`
	zr := buildInMemoryZIP(t, map[string]string{
		"conversations-000.json": shard0,
		"conversations-001.json": shard1,
	})
	fmtKind, err := SniffZIPFormat(zr)
	if err != nil || fmtKind != FormatChatGPTZIP {
		t.Fatalf("expected FormatChatGPTZIP, got %q err=%v", fmtKind, err)
	}
	notes, srcs, err := ParseChatGPTZIP(zr)
	if err != nil || len(srcs) != 2 {
		t.Fatalf("ParseChatGPTZIP failed: srcs=%v err=%v", srcs, err)
	}

	foundActive := false
	foundShard2 := false
	foundLockedSecret := false
	for _, n := range notes {
		if strings.Contains(n.Text, "ABANDONED_REGENERATED_BRANCH") {
			t.Fatalf("abandoned non-current_node branch leaked into import: %+v", n)
		}
		if strings.Contains(n.Text, "verify SPV block headers") {
			foundActive = true
		}
		if strings.Contains(n.Text, "v0.2.1 fast-follow") {
			foundShard2 = true
		}
		if strings.Contains(n.Text, secretTok) {
			if !n.Locked || n.Level < memory.LockedNoteLevel {
				t.Fatalf("secret bio note must auto-upgrade to Locked L80: %+v", n)
			}
			foundLockedSecret = true
		}
	}
	if !foundActive || !foundShard2 || !foundLockedSecret {
		t.Fatalf("missing expected ChatGPT extracted notes (active=%v shard2=%v secretLocked=%v): %+v",
			foundActive, foundShard2, foundLockedSecret, notes)
	}
}

func TestDeepSeekZIPReconstructsKeptUserBranchOnly(t *testing.T) {
	sessionJSON := `{
		"id": "sess-42",
		"title": "Nektar Ops",
		"current_message_id": 4,
		"messages": [
			{"id": 1, "parent_id": null, "role": "USER", "fragments": [{"type": "REQUEST", "content": "Remember: always run go vet before tagging releases"}]},
			{"id": 2, "parent_id": 1, "role": "USER", "fragments": [{"type": "REQUEST", "content": "Remember: EDITED_AWAY_DEEPSEEK_BRANCH_MUST_SKIP"}]},
			{"id": 3, "parent_id": 1, "role": "ASSISTANT", "fragments": [{"type": "RESPONSE", "content": "Remember: ASSISTANT_TEXT_MUST_NEVER_BE_IMPORTED"}]},
			{"id": 4, "parent_id": 3, "role": "USER", "fragments": [{"type": "REQUEST", "content": "DECISION: keep Rules engine 100% zero-CGO pure Go"}]}
		]
	}`
	zr := buildInMemoryZIP(t, map[string]string{
		"manifest.json":              `{"export_format_version": 3}`,
		"chat_sessions/sess-42.json": sessionJSON,
	})
	fmtKind, err := SniffZIPFormat(zr)
	if err != nil || fmtKind != FormatDeepSeekZIP {
		t.Fatalf("expected FormatDeepSeekZIP, got %q err=%v", fmtKind, err)
	}
	notes, srcs, err := ParseDeepSeekZIP(zr)
	if err != nil || len(srcs) != 1 {
		t.Fatalf("ParseDeepSeekZIP failed: srcs=%v err=%v", srcs, err)
	}
	if len(notes) != 2 {
		t.Fatalf("expected exactly 2 kept user directives, got %d: %+v", len(notes), notes)
	}
	for _, n := range notes {
		if strings.Contains(n.Text, "EDITED_AWAY_DEEPSEEK_BRANCH") || strings.Contains(n.Text, "ASSISTANT_TEXT_MUST_NEVER_BE_IMPORTED") {
			t.Fatalf("leaked off-branch or assistant message into DeepSeek import: %+v", n)
		}
	}
}

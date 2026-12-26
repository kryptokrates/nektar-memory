package dock

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/speakeasy-api/agenthooks"
)

func renderClaudePluginHooksJSON() ([]byte, error) {
	cmd := FormatHookRunCommand("nektar-memory", agenthooks.ProviderClaudeCode)
	events := []string{"PreCompact", "PostToolUse", "PreToolUse", "SessionStart", "Stop", "UserPromptSubmit"}
	hooks := make(map[string]any, len(events))
	for _, ev := range events {
		hooks[ev] = []map[string]any{{
			"hooks": []map[string]any{{
				"type":    "command",
				"command": cmd,
			}},
		}}
	}
	b, err := json.MarshalIndent(map[string]any{"hooks": hooks}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func renderCursorPluginHooksJSON() ([]byte, error) {
	cmd := FormatHookRunCommand("nektar-memory", agenthooks.ProviderCursor)
	events := []string{"beforeSubmitPrompt", "postToolUse", "preCompact", "preToolUse", "sessionStart", "stop"}
	hooks := make(map[string]any, len(events))
	for _, ev := range events {
		hooks[ev] = []map[string]any{{
			"type":    "command",
			"command": cmd,
		}}
	}
	b, err := json.MarshalIndent(map[string]any{
		"version": 1,
		"hooks":   hooks,
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func TestPluginHooksJSONMatchDeclarativeHookSpec(t *testing.T) {
	wantClaude, err := renderClaudePluginHooksJSON()
	if err != nil {
		t.Fatal(err)
	}
	gotClaude, err := os.ReadFile(filepath.Join("..", "..", ".claude-plugin", "hooks", "hooks.json"))
	if err != nil {
		t.Fatalf("read .claude-plugin/hooks/hooks.json: %v", err)
	}
	gotClaude = bytes.ReplaceAll(gotClaude, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(wantClaude, gotClaude) {
		t.Fatalf(".claude-plugin/hooks/hooks.json drifted:\n--- want ---\n%s\n--- got ---\n%s", string(wantClaude), string(gotClaude))
	}

	wantCursor, err := renderCursorPluginHooksJSON()
	if err != nil {
		t.Fatal(err)
	}
	gotCursor, err := os.ReadFile(filepath.Join("..", "..", ".cursor-plugin", "hooks", "hooks.json"))
	if err != nil {
		t.Fatalf("read .cursor-plugin/hooks/hooks.json: %v", err)
	}
	gotCursor = bytes.ReplaceAll(gotCursor, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(wantCursor, gotCursor) {
		t.Fatalf(".cursor-plugin/hooks/hooks.json drifted:\n--- want ---\n%s\n--- got ---\n%s", string(wantCursor), string(gotCursor))
	}
}

func TestQuoteHookCommandNormalizesWindowsBackslashes(t *testing.T) {
	got := quoteHookCommand(`C:\Users\nedzo\AppData\Local\nektar\nektar-memory.exe`, "hook run --provider=claude-code")
	want := "C:/Users/nedzo/AppData/Local/nektar/nektar-memory.exe hook run --provider=claude-code"
	if got != want {
		t.Fatalf("quoteHookCommand Windows path = %q, want %q", got, want)
	}
}

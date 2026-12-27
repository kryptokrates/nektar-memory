package hooks

import (
	"bytes"
	"io"
	"net/http"
	"strings"

	"github.com/kryptokrates/nektar-core/sysutil"
)

// NormalizeProviderID maps Nektar client aliases and agenthooks provider names to canonical agenthooks provider IDs.
func NormalizeProviderID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "auto", "universal", "claude", "claude-code", "claudecode":
		return "claude-code"
	case "cursor":
		return "cursor"
	case "codex", "codex-cli", "codexcli":
		return "codex"
	case "gemini", "gemini-cli", "geminicli":
		return "gemini"
	case "antigravity", "agy":
		return "antigravity"
	case "hermes", "hermes-agent":
		return "hermes"
	case "opencode":
		return "opencode"
	case "kimi":
		return "kimi"
	case "openclaw", "open-claw", "openbot", "open-bot":
		return "openclaw"
	case "copilot", "copilot-cli":
		return "copilot-cli"
	case "vscode", "vscode-copilot":
		return "vscode-copilot"
	default:
		return s
	}
}

// ServeEventHTTP executes a lifecycle hook payload (`SessionStart`, `UserPromptSubmit`,
// `PostToolUse`, `PreCompact`, `Stop`, etc.) against backend over loopback HTTP.
func ServeEventHTTP(w http.ResponseWriter, r *http.Request, backend Backend) {
	if backend == nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"ok":false,"error":"memory hook backend unavailable"}` + "\n"))
		return
	}
	q := r.URL.Query()
	provider := q.Get("provider")
	if strings.TrimSpace(provider) == "" {
		provider = q.Get("client")
	}
	if strings.TrimSpace(provider) == "" {
		provider = r.Header.Get("X-Nektar-Client")
	}
	provider = NormalizeProviderID(provider)
	event := strings.TrimSpace(q.Get("event"))

	raw, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"error":"failed to read hook body"}` + "\n"))
		return
	}
	clean := bytes.TrimSpace(sysutil.StripJSONC(raw))
	if len(clean) == 0 {
		clean = []byte("{}")
	}

	if provider == "hermes" {
		out := ServeHermesHookEvent(r.Context(), backend, event, clean)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if trimmed := bytes.TrimSpace(out); len(trimmed) > 0 {
			_, _ = w.Write(append(trimmed, '\n'))
		}
		return
	}

	runnerArgs := []string{"run", "--provider=" + provider}
	if event != "" {
		runnerArgs = append(runnerArgs, "--event="+event)
	}
	runner := NewRunner(backend)
	var outBuf, errBuf bytes.Buffer
	_ = runner.Run(r.Context(), runnerArgs, bytes.NewReader(clean), &outBuf, &errBuf)

	trimmed := bytes.TrimSpace(outBuf.Bytes())
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if len(trimmed) > 0 {
		_, _ = w.Write(append(trimmed, '\n'))
	}
}

package hooks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	memory "github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/protocol"
	"github.com/kryptokrates/nektar-core/sysutil"
	"github.com/kryptokrates/nektar-memory/internal/extract"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

type hermesShellHookPayload struct {
	HookEventName    string          `json:"hook_event_name"`
	HookEventNameAlt string          `json:"hookEventName"`
	Event            string          `json:"event"`
	ToolName         string          `json:"tool_name"`
	ToolInput        json.RawMessage `json:"tool_input"`
	Args             json.RawMessage `json:"args"`
	SessionID        string          `json:"session_id"`
	ParentSessionID  string          `json:"parent_session_id"`
	CWD              string          `json:"cwd"`
	Profile          string          `json:"profile"`
	UserMessage      string          `json:"user_message"`
	Prompt           string          `json:"prompt"`
	Extra            struct {
		UserMessage string          `json:"user_message"`
		Result      json.RawMessage `json:"result"`
		Error       string          `json:"error"`
		Completed   bool            `json:"completed"`
		Interrupted bool            `json:"interrupted"`
		Kind        string          `json:"kind"`
		Reason      string          `json:"reason"`
	} `json:"extra"`
}

// TryRunHermesCLI intercepts `--provider=hermes` in CLI `hook run` invocations so standalone
// `nektar-memory hook run --provider=hermes` speaks Hermes v1.0.8's native shell-hook JSON wire directly.
func TryRunHermesCLI(ctx context.Context, backend Backend, runnerArgs []string, stdin io.Reader, stdout io.Writer) (handled bool, err error) {
	isHermes := false
	explicitEvent := ""
	for i := 0; i < len(runnerArgs); i++ {
		a := strings.TrimSpace(runnerArgs[i])
		low := strings.ToLower(a)
		switch {
		case strings.HasPrefix(low, "--provider="), strings.HasPrefix(low, "-provider="):
			val := a[strings.IndexByte(a, '=')+1:]
			isHermes = NormalizeProviderID(val) == "hermes"
		case (low == "--provider" || low == "-provider") && i+1 < len(runnerArgs):
			isHermes = NormalizeProviderID(runnerArgs[i+1]) == "hermes"
			i++
		case strings.HasPrefix(low, "--event="), strings.HasPrefix(low, "-event="):
			explicitEvent = a[strings.IndexByte(a, '=')+1:]
		case (low == "--event" || low == "-event") && i+1 < len(runnerArgs):
			explicitEvent = runnerArgs[i+1]
			i++
		}
	}
	if !isHermes {
		return false, nil
	}
	var raw []byte
	if stdin != nil {
		raw, _ = io.ReadAll(io.LimitReader(stdin, 2<<20))
	}
	clean := bytes.TrimSpace(sysutil.StripJSONC(raw))
	if len(clean) == 0 {
		clean = []byte("{}")
	}
	out := ServeHermesHookEvent(ctx, backend, explicitEvent, clean)
	if stdout != nil && len(out) > 0 {
		_, _ = stdout.Write(append(bytes.TrimSpace(out), '\n'))
	}
	return true, nil
}

// ServeHermesHookEvent handles Hermes v1.0.8 native shell-hook lifecycle payloads (`pre_llm_call`,
// `post_tool_call`, `on_session_start`, `on_session_end`, `post_compaction`) in pure Go with zero Python plugins.
func ServeHermesHookEvent(ctx context.Context, b Backend, explicitEvent string, cleanJSON []byte) []byte {
	emptyJSON := []byte("{}")
	if b == nil {
		return emptyJSON
	}
	var p hermesShellHookPayload
	if json.Unmarshal(cleanJSON, &p) != nil {
		return emptyJSON
	}
	ev := strings.ToLower(strings.TrimSpace(sysutil.FirstNonEmpty(explicitEvent, p.HookEventName, p.HookEventNameAlt, p.Event)))
	cwd := strings.TrimSpace(p.CWD)
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	sessionID := strings.TrimSpace(sysutil.FirstNonEmpty(p.SessionID, p.ParentSessionID))
	if sessionID == "" {
		sum := sha256.Sum256([]byte("hermes\x00" + cwd))
		sessionID = "sess-" + hex.EncodeToString(sum[:8])
	}
	isSubagent := strings.TrimSpace(os.Getenv("NEKTAR_SUBAGENT")) == "1" ||
		strings.HasPrefix(strings.ToLower(sessionID), "subagent-") ||
		strings.HasPrefix(strings.ToLower(sessionID), "sub-") ||
		strings.HasPrefix(strings.ToLower(sessionID), "cron-")
	space := b.ResolveSpaceForCWD(cwd)
	scope := hermesCallScope{
		space:      space,
		sessionID:  sessionID,
		cwd:        cwd,
		isSubagent: isSubagent,
	}

	switch ev {
	case "pre_llm_call", "userpromptsubmit", "user_prompt_submit":
		return handleHermesPreLLMCall(ctx, b, scope, &p)
	case "post_tool_call", "posttooluse", "post_tool_use":
		handleHermesPostToolCall(ctx, b, scope, &p)
		return emptyJSON
	case "on_session_start", "on_session_open", "sessionstart", "session_start":
		tCtx, cancel := context.WithTimeout(ctx, DefaultPostHookTimeout)
		defer cancel()
		_, _ = b.AppendTrace(tCtx, memory.AppendTraceInput{
			Space:     space,
			SessionID: sessionID,
			Client:    "dock:hermes",
			EventKind: protocol.TraceEventSessionStart,
			Summary:   fmt.Sprintf("SessionStart (%s)", space),
		})
		return emptyJSON
	case "post_compaction", "precompact", "pre_compact":
		if !isSubagent {
			tCtx, cancel := context.WithTimeout(ctx, DefaultPostHookTimeout)
			defer cancel()
			_, _ = b.AppendTrace(tCtx, memory.AppendTraceInput{
				Space:     space,
				SessionID: sessionID,
				Client:    "dock:hermes",
				EventKind: protocol.TraceEventPreCompact,
				Summary:   fmt.Sprintf("Hermes compaction (%s)", sysutil.FirstNonEmpty(p.Extra.Kind, p.Extra.Reason, "auto")),
			})
			_ = maybeAutoPromoteBackendSession(tCtx, b, "hermes", sessionID)
		}
		return emptyJSON
	case "on_session_end", "on_session_finalize", "stop":
		if !isSubagent {
			tCtx, cancel := context.WithTimeout(ctx, DefaultPostHookTimeout)
			defer cancel()
			_ = maybeAutoPromoteBackendSession(tCtx, b, "hermes", sessionID)
		}
		return emptyJSON
	default:
		return emptyJSON
	}
}

type hermesCallScope struct {
	space      string
	sessionID  string
	cwd        string
	isSubagent bool
}

func handleHermesPreLLMCall(ctx context.Context, b Backend, sc hermesCallScope, p *hermesShellHookPayload) []byte {
	space, sessionID, cwd, isSubagent := sc.space, sc.sessionID, sc.cwd, sc.isSubagent
	rawPrompt := strings.TrimSpace(sysutil.FirstNonEmpty(p.Extra.UserMessage, p.UserMessage, p.Prompt))
	if len(rawPrompt) < 3 {
		return []byte("{}")
	}
	pCtx, cancel := context.WithTimeout(ctx, ResolvePreHookTimeout())
	defer cancel()

	cleanPrompt, hadSecret, _ := RedactAndClassifyBytes(pCtx, []byte(rawPrompt))
	resp, err := b.Prefetch(pCtx, PrefetchRequest{
		ClientID: "hermes",
		Space:    space,
		Query:    string(cleanPrompt),
		CWD:      cwd,
		Limit:    5,
	})
	if err != nil || resp == nil || resp.Paused {
		return []byte("{}")
	}
	deadEnds := CollectAndMergeDeadEnds(pCtx, b, space, string(cleanPrompt), sessionID)
	injected := FormatInjectedContextWithDeadEnds(resp.Notes, deadEnds)
	citedRefs := make([]string, 0, len(resp.Notes))
	for _, n := range resp.Notes {
		citedRefs = append(citedRefs, fmt.Sprintf("%s#%d", n.Space, n.Seq))
	}

	tCtx, tCancel := context.WithTimeout(ctx, DefaultPostHookTimeout)
	defer tCancel()
	if !isSubagent {
		if dirs := extract.ExtractDirectives(rawPrompt, space); len(dirs) > 0 {
			_, _ = b.SaveDirectives(tCtx, "hermes", sessionID, dirs, "")
		}
		if goal := strings.TrimSpace(string(cleanPrompt)); goal != "" {
			if len(goal) > 240 {
				goal = goal[:237] + "..."
			}
			_ = b.CaptureSession(tCtx, memindex.SessionCapsule{
				SessionID:  sessionID,
				Client:     "hermes",
				Space:      space,
				CWD:        cwd,
				PromptGoal: goal,
			})
		}
	}
	_, _ = b.AppendTrace(tCtx, memory.AppendTraceInput{
		Space:          space,
		SessionID:      sessionID,
		Client:         "dock:hermes",
		EventKind:      protocol.TraceEventPromptPrefetch,
		InputBytes:     cleanPrompt,
		OutputBytes:    []byte(injected),
		DerivedFromIDs: citedRefs,
		HasSecret:      hadSecret,
		Summary:        fmt.Sprintf("PromptPrefetch (%d notes recalled)", len(resp.Notes)),
	})
	if strings.TrimSpace(injected) == "" {
		return []byte("{}")
	}
	out, err := json.Marshal(map[string]string{"context": injected})
	if err != nil {
		return []byte("{}")
	}
	return out
}

func handleHermesPostToolCall(ctx context.Context, b Backend, sc hermesCallScope, p *hermesShellHookPayload) {
	space, sessionID, cwd, isSubagent := sc.space, sc.sessionID, sc.cwd, sc.isSubagent
	toolName := strings.TrimSpace(p.ToolName)
	lowTool := strings.ToLower(toolName)
	if strings.Contains(lowTool, "nektar") && strings.Contains(lowTool, "recall") {
		return
	}
	tCtx, cancel := context.WithTimeout(ctx, DefaultPostHookTimeout)
	defer cancel()

	toolIn := p.ToolInput
	if len(bytes.TrimSpace(toolIn)) == 0 || string(bytes.TrimSpace(toolIn)) == "null" {
		toolIn = p.Args
	}
	toolOut := unwrapHermesResultBytes(p.Extra.Result)
	summary, rawPayload := SummarizeAndDiffToolPost(toolName, toolIn, toolOut, cwd)
	cleanIn, inSecret, _ := RedactAndClassifyBytes(tCtx, toolIn)
	cleanPayload, outSecret, _ := RedactAndClassifyBytes(tCtx, rawPayload)
	cleanSumBytes, sumSecret, _ := RedactAndClassifyBytes(tCtx, []byte(summary))

	trRes, _ := b.AppendTrace(tCtx, memory.AppendTraceInput{
		Space:        space,
		SessionID:    sessionID,
		Client:       "dock:hermes",
		EventKind:    protocol.TraceEventPostTool,
		ToolName:     toolName,
		InputBytes:   cleanIn,
		OutputBytes:  cleanPayload,
		PayloadBytes: cleanPayload,
		Summary:      string(cleanSumBytes),
		HasSecret:    inSecret || outSecret || sumSecret,
	})
	if !isSubagent {
		var traceHash string
		if trRes != nil {
			traceHash = trRes.TransitionHash
		}
		failed := strings.TrimSpace(p.Extra.Error) != ""
		if stepCap, ok := buildStepSessionCapsule(
			sessionID, "hermes", space, cwd, toolName,
			cleanIn, cleanPayload, string(cleanSumBytes), failed, traceHash,
		); ok {
			_ = b.CaptureSession(tCtx, stepCap)
		}
	}
}

func unwrapHermesResultBytes(raw json.RawMessage) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil
	}
	var asStr string
	if json.Unmarshal(trimmed, &asStr) == nil {
		return []byte(asStr)
	}
	return trimmed
}

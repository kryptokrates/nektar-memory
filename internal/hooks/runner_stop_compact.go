package hooks

import (
	"context"
	"strings"

	memory "github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/protocol"
	"github.com/kryptokrates/nektar-memory/internal/extract"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/speakeasy-api/agenthooks"
)

func extractLatestProgressLineFromNotes(notes []PrefetchNote) string {
	latest := ""
	for _, n := range notes {
		inFence := false
		for rawLine := range strings.SplitSeq(strings.ReplaceAll(n.Text, "\r\n", "\n"), "\n") {
			t := strings.TrimSpace(rawLine)
			if strings.HasPrefix(t, "```") {
				inFence = !inFence
				continue
			}
			if !inFence && strings.HasPrefix(t, "::PROGRESS{") && strings.HasSuffix(t, "}") {
				latest = t
			}
		}
	}
	return latest
}

func makeCompactPreHandler(b Backend) func(context.Context, *agenthooks.CompactEvent) error {
	return func(ctx context.Context, e *agenthooks.CompactEvent) error {
		if b == nil || e.Backfilled || isSubagentHookEvent(&e.Event) {
			return nil
		}
		tCtx, cancel := context.WithTimeout(ctx, DefaultPostHookTimeout)
		defer cancel()

		clientID, sessionID, cwd := resolveEventClientAndSession(&e.Event)
		space := b.ResolveSpaceForCWD(cwd)
		cleanInst, hadSecret, _ := RedactAndClassifyBytes(tCtx, []byte(e.Instructions))

		// Preserve active `::PROGRESS{...}` verbatim across context compaction!
		progressLine := ""
		if pf, pfErr := b.Prefetch(tCtx, PrefetchRequest{
			ClientID: clientID,
			Space:    space,
			Query:    "::PROGRESS",
			Limit:    8,
		}); pfErr == nil && pf != nil {
			progressLine = extractLatestProgressLineFromNotes(pf.Notes)
		}
		outPayload := cleanInst
		summary := "PreCompact checkpoint (" + firstNonEmptyStr(e.Trigger, "auto") + ")"
		if progressLine != "" {
			if len(outPayload) > 0 {
				outPayload = append(outPayload, '\n')
			}
			outPayload = append(outPayload, []byte("[PRESERVED_PROGRESS] "+progressLine)...)
			summary += " — preserved " + progressLine
		}
		_, _ = b.AppendTrace(tCtx, memory.AppendTraceInput{
			Space:       space,
			SessionID:   sessionID,
			Client:      "dock:" + clientID,
			EventKind:   protocol.TraceEventPreCompact,
			InputBytes:  []byte(e.Trigger),
			OutputBytes: outPayload,
			HasSecret:   hadSecret,
			Summary:     summary,
		})
		msgs := collectSessionMessagesFromTranscript(e.Provider, e.Session.TranscriptPath)
		draft := extract.SynthesizeSessionCapsule(extract.SessionTranscriptInput{
			SessionID: sessionID,
			Client:    clientID,
			Space:     space,
			CWD:       cwd,
			Messages:  msgs,
		})
		if draft.OutcomeSummary == "" && progressLine != "" {
			draft.OutcomeSummary = progressLine
		}
		if draft.PromptGoal != "" || draft.OutcomeSummary != "" {
			_ = b.CaptureSession(tCtx, memindex.SessionCapsule{
				SessionID:      sessionID,
				Client:         clientID,
				Space:          space,
				CWD:            cwd,
				PromptGoal:     draft.PromptGoal,
				OutcomeSummary: draft.OutcomeSummary,
			})
		}
		_ = maybeAutoPromoteBackendSession(tCtx, b, clientID, sessionID)
		return nil
	}
}

func makeStopHandler(b Backend) func(context.Context, *agenthooks.StopEvent) (agenthooks.StopDecision, error) {
	return func(ctx context.Context, e *agenthooks.StopEvent) (agenthooks.StopDecision, error) {
		// Subagent Read-Only Fence: subagents and cron workers NEVER auto-mutate the Owner's Space on Stop!
		if b == nil || e.Backfilled || isSubagentHookEvent(&e.Event) {
			return agenthooks.Finish(), nil
		}
		tCtx, cancel := context.WithTimeout(ctx, DefaultPostHookTimeout)
		defer cancel()

		clientID, sessionID, cwd := resolveEventClientAndSession(&e.Event)
		if contInst := CheckVerifyBeforeStop(tCtx, b, e, sessionID); contInst != "" {
			return agenthooks.ContinueWith(contInst), nil
		}
		space := b.ResolveSpaceForCWD(cwd)
		userCorpus := collectUserPromptsFromTranscript(e.Provider, e.Session.TranscriptPath)
		if userCorpus != "" {
			dirs := extract.ExtractDirectives(userCorpus, space)
			if len(dirs) > 0 {
				_, _ = b.SaveDirectives(tCtx, clientID, sessionID, dirs, "")
			}
		}
		msgs := collectSessionMessagesFromTranscript(e.Provider, e.Session.TranscriptPath)
		if len(msgs) > 0 {
			draft := extract.SynthesizeSessionCapsule(extract.SessionTranscriptInput{
				SessionID: sessionID,
				Client:    clientID,
				Space:     space,
				CWD:       cwd,
				Messages:  msgs,
			})
			if draft.PromptGoal != "" || draft.OutcomeSummary != "" {
				_ = b.CaptureSession(tCtx, memindex.SessionCapsule{
					SessionID:      sessionID,
					Client:         clientID,
					Space:          space,
					CWD:            cwd,
					PromptGoal:     draft.PromptGoal,
					OutcomeSummary: draft.OutcomeSummary,
				})
			}
		} else if fm := strings.TrimSpace(e.FinalMessage); fm != "" {
			cleanFM, _, _ := RedactAndClassifyBytes(tCtx, []byte(fm))
			outSum := strings.TrimSpace(string(cleanFM))
			if len(outSum) > 360 {
				outSum = outSum[:357] + "..."
			}
			_ = b.CaptureSession(tCtx, memindex.SessionCapsule{SessionID: sessionID, Client: clientID, Space: space, CWD: cwd, OutcomeSummary: outSum})
		}
		promo := maybeAutoPromoteBackendSession(tCtx, b, clientID, sessionID)
		if sysMsg := formatAutoPromoteSystemMessage(promo); sysMsg != "" {
			return agenthooks.Finish().WithSystemMessage(sysMsg), nil
		}
		return agenthooks.Finish(), nil
	}
}

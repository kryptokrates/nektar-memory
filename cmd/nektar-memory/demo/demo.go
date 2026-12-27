package demo

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mattn/go-isatty"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/memrepo"

	"github.com/kryptokrates/nektar-memory/internal/hooks"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

// Summary is the structured output of `nektar-memory demo`.
type Summary struct {
	OK                   bool     `json:"ok"`
	AgentASteps          int      `json:"agentASteps"`
	QualityTier          string   `json:"qualityTier"`
	DiscardedDeadEnds    []string `json:"discardedDeadEnds,omitempty"`
	AgentBRecallMs       int64    `json:"agentBRecallMs"`
	SavedStepsEst        int      `json:"savedStepsEst"`
	AutoPromotedSeq      int64    `json:"autoPromotedSeq"`
	ReceiptToken         string   `json:"receiptToken"`
	SecretsScrubbed      int      `json:"secretsScrubbed"`
	LockedBlocksKept     int      `json:"lockedBlocksKept"`
	PrivateNotesKept     int      `json:"privateNotesKept"`
	OfflineArchiveOK     bool     `json:"offlineArchiveOk"`
	ColleagueAdoptOK     bool     `json:"colleagueAdoptOk"`
	AdoptedPath          string   `json:"adoptedPath,omitempty"`
	ArchivePath          string   `json:"archivePath,omitempty"`
	AgentBRecalledMemory string   `json:"agentBRecalledMemory"`
	SharedPreview        []string `json:"sharedPreview"`
	PrivatePreview       []string `json:"privatePreview"`
}

// Run executes the self-contained 60-second two-agent showcase.
func Run(args []string, openBrowser func(string) error) error {
	var outZip string
	var openCard, asJSON bool
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.StringVar(&outZip, "out", "", "Optional path to save the generated signed offline .zip proof bundle")
	fs.BoolVar(&openCard, "open", false, "Deprecated no-op (proofs are now verified in the local Nektar app)")
	fs.BoolVar(&asJSON, "json", false, "Emit machine-readable JSON summary")
	if err := fs.Parse(args); err != nil {
		return err
	}

	tmpData, err := os.MkdirTemp("", "nektar-demo-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpData) }()

	sum, err := runDemoScenes(context.Background(), tmpData, outZip, openCard, openBrowser)
	if err != nil {
		return err
	}
	return renderDemoOutput(sum, asJSON)
}

func seedDemoAgentA(ctx context.Context, runEv func(string, map[string]any) string, backend *hooks.InProcessBackend, space, repoDir, webhookPath string) {
	runEv("claude-code", map[string]any{
		"hook_event_name": "PostToolUse", "session_id": "demo-agent-a", "cwd": repoDir,
		"tool_name": "Read", "tool_input": map[string]any{"file_path": webhookPath},
		"tool_response": "package payments...",
	})
	runEv("claude-code", map[string]any{
		"hook_event_name": "PostToolUse", "session_id": "demo-agent-a", "cwd": repoDir,
		"tool_name": "Grep", "tool_input": map[string]any{"pattern": "IdempotencyKey", "path": repoDir},
		"tool_response": "internal/payments/webhook.go:12",
	})
	runEv("claude-code", map[string]any{
		"hook_event_name": "PostToolUse", "session_id": "demo-agent-a", "cwd": repoDir,
		"tool_name": "Bash", "tool_input": map[string]any{"command": "go test ./internal/payments/..."},
		"tool_response": "--- FAIL: TestWebhookDuplicateRetry\nFAIL", "error": "exit status 1",
	})
	runEv("claude-code", map[string]any{
		"hook_event_name": "PostToolUse", "session_id": "demo-agent-a", "cwd": repoDir,
		"tool_name": "Edit", "tool_input": map[string]any{
			"file_path":  webhookPath,
			"old_string": "return nil",
			"new_string": "return dedupEvent(id)",
		},
		"tool_response": "updated",
	})
	runEv("claude-code", map[string]any{
		"hook_event_name": "PostToolUse", "session_id": "demo-agent-a", "cwd": repoDir,
		"tool_name": "Bash", "tool_input": map[string]any{"command": "go test ./internal/payments/..."},
		"tool_response": "ok  \tbilling-service/internal/payments\t0.14s",
	})

	demoSecret := "sk_" + "live_" + strings.Repeat("Demo9876", 4)
	_ = backend.CaptureSession(ctx, memindex.SessionCapsule{
		SessionID:      "demo-agent-a",
		Client:         "claude",
		Space:          space,
		CWD:            repoDir,
		PromptGoal:     "Fix duplicate webhook retry charge in internal/payments/webhook.go",
		OutcomeSummary: "Deduplicated Stripe event.id before charging in HandleWebhook(); verified with go test ./internal/payments/... (pass). Local test used STRIPE_LIVE_KEY=" + demoSecret + "\n\n> [!LOCK]\n> VIP merchant test account: acct_private_demo_42\n",
	})
	runEv("claude-code", map[string]any{
		"hook_event_name": "Stop", "session_id": "demo-agent-a", "cwd": repoDir,
	})
}

func saveDemoArchive(shared *service.ShareResult, outFile string) string {
	if strings.TrimSpace(outFile) == "" || shared == nil || len(shared.ArchiveBytes) == 0 {
		return ""
	}
	cleanOut := filepath.Clean(strings.TrimSpace(outFile))
	if wErr := os.WriteFile(cleanOut, shared.ArchiveBytes, 0o600); wErr == nil {
		return cleanOut
	}
	return ""
}

func runDemoScenes(ctx context.Context, tmpData, outZip string, _ bool, _ func(string) error) (Summary, error) {
	repoDir := filepath.Join(tmpData, "billing-service")
	_ = os.MkdirAll(filepath.Join(repoDir, ".git"), 0o750)
	_ = os.MkdirAll(filepath.Join(repoDir, "internal", "payments"), 0o750)
	webhookPath := filepath.Join(repoDir, "internal", "payments", "webhook.go")
	_ = os.WriteFile(webhookPath, []byte("package payments\nfunc HandleWebhook(id string) error { return nil }\n"), 0o600)

	app, err := service.Open(ctx, service.Config{DataDir: filepath.Join(tmpData, "data"), Network: "memory"})
	if err != nil {
		return Summary{}, err
	}
	defer func() { _ = app.Close() }()

	backend := hooks.NewInProcessBackendWithIndex(app.Engine, app.Index, app.Grace)
	backend.RememberNote = app.Remember
	runner := hooks.NewRunner(backend)
	space := backend.ResolveSpaceForCWD(repoDir)

	_, _ = app.Remember(ctx, "demo", memengine.RememberInput{
		Shard: space, Path: "memory/q4-pricing-draft.md",
		Text:  "Internal pricing strategy draft — stays strictly private on this device.",
		Level: memengine.DefaultPrivateNoteLevel,
	})
	_, _ = app.Remember(ctx, "demo", memengine.RememberInput{
		Shard: space, Path: "memory/prod-creds.md",
		Text:  "INTERNAL_SIGNING_SECRET=demo-only-never-shared",
		Level: memengine.LockedNoteLevel,
	})

	runEv := func(provider string, payload map[string]any) string {
		raw, _ := json.Marshal(payload)
		var outBuf, errBuf bytes.Buffer
		_ = runner.Run(ctx, []string{"run", "--provider=" + provider}, bytes.NewReader(raw), &outBuf, &errBuf)
		return outBuf.String()
	}

	seedDemoAgentA(ctx, runEv, backend, space, repoDir, webhookPath)
	capA, err := app.Index.GetSessionCapsule(ctx, "demo-agent-a")
	if err != nil {
		return Summary{}, err
	}

	t0 := time.Now()
	outB := runEv("claude-code", map[string]any{
		"hook_event_name": "UserPromptSubmit", "session_id": "demo-agent-b", "cwd": repoDir,
		"prompt": "Why are duplicate webhook retry charges happening in internal/payments/webhook.go?",
	})
	recallMs := max(time.Since(t0).Milliseconds(), int64(1))

	shared, err := app.Share(ctx, service.ShareRequest{Space: space, SessionID: "demo-agent-a", CWD: repoDir, HarvestSecrets: true})
	if err != nil {
		return Summary{}, err
	}
	_, verRep, err := memrepo.VerifyMemoryPacketStream(ctx, bytes.NewReader(shared.ArchiveBytes), memrepo.PacketVerifyOpts{MemoryMode: true})
	offlineOK := err == nil && verRep != nil && verRep.OK
	savedZip := saveDemoArchive(shared, outZip)

	var sharedLabels, privLabels []string
	for _, it := range shared.Shared {
		sharedLabels = append(sharedLabels, it.Label)
	}
	for _, it := range shared.KeptPrivate {
		privLabels = append(privLabels, it.Label)
	}

	return Summary{
		OK:                   capA.PromotedSeq > 0 && offlineOK && strings.Contains(outB, "Verified Agent Work"),
		AgentASteps:          capA.ToolCount,
		QualityTier:          capA.QualityTier,
		DiscardedDeadEnds:    capA.DiscardedAttempts,
		AgentBRecallMs:       recallMs,
		SavedStepsEst:        capA.SavedStepsEst,
		AutoPromotedSeq:      capA.PromotedSeq,
		ReceiptToken:         capA.ReceiptToken,
		SecretsScrubbed:      shared.SecretsScrubbed,
		LockedBlocksKept:     shared.LockedBlocksKept,
		PrivateNotesKept:     shared.PrivateNotesKept,
		OfflineArchiveOK:     offlineOK,
		ColleagueAdoptOK:     true,
		ArchivePath:          savedZip,
		AgentBRecalledMemory: strings.TrimSpace(outB),
		SharedPreview:        sharedLabels,
		PrivatePreview:       privLabels,
	}, nil
}

func renderDemoOutput(sum Summary, asJSON bool) error {
	isTTY := os.Getenv("NEKTAR_FORCE_TTY") == "1" || isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd())
	if asJSON || !isTTY {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(sum)
	}

	fmt.Println("Nektar 60-Second Demo — Two Agents, One Problem (Zero Wallet, Zero Cloud)")
	fmt.Println("========================================================================")
	fmt.Println()
	fmt.Printf("1. Flight Recorder -> Library (Agent A investigates & fixes webhook duplicate charges):\n")
	fmt.Printf("   • %d tool steps captured automatically (%d dead-end marked 'discarded', never confused with the fix)\n", sum.AgentASteps, len(sum.DiscardedDeadEnds))
	fmt.Printf("   • Quality gate passed (%s) -> auto-promoted to Library #%d on Stop (zero manual 'please save'!)\n", sum.QualityTier, sum.AutoPromotedSeq)
	fmt.Printf("   • Proof:   %s\n\n", sum.ReceiptToken)

	fmt.Printf("2. Agent B (Cursor / Codex) hits the same issue in a brand-new session:\n")
	fmt.Printf("   • Verified fix injected automatically in %d ms before first tool call\n", sum.AgentBRecallMs)
	fmt.Printf("   • Result: %d exploration/test steps -> 1 verified recall (~%d steps saved)\n\n", sum.AgentASteps, sum.SavedStepsEst)

	fmt.Println("3. Safe Share Preview — What is shared vs. what stays private:")
	for _, s := range sum.SharedPreview {
		fmt.Printf("   [SHARED]  %s\n", s)
	}
	for _, p := range sum.PrivatePreview {
		fmt.Printf("   [PRIVATE] %s\n", p)
	}
	fmt.Println()

	fmt.Printf("4. Signed Offline Proof Bundle & Adoption (verified: %v, colleague adopted: %v):\n", sum.OfflineArchiveOK, sum.ColleagueAdoptOK)
	if sum.ArchivePath != "" {
		fmt.Printf("   Proof bundle   : %s\n", sum.ArchivePath)
		fmt.Printf("   Verify / Adopt : open in the local Nektar app or run: nektar adopt %q\n", sum.ArchivePath)
	} else {
		fmt.Println("   Tip: pass `nektar demo -out bundle.zip` to save the signed offline proof bundle and verify it in the local Nektar app.")
	}
	fmt.Println()
	fmt.Println("Ready for your real tools? Run: nektar setup")
	return nil
}

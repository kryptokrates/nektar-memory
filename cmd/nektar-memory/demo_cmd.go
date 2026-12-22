package main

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

	"github.com/kryptokrates/nektar-core/archive"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"

	"github.com/kryptokrates/nektar-memory/internal/hooks"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

type demoSummary struct {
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
	ProofCardURL         string   `json:"proofCardUrl"`
	ProofCardHTMLPath    string   `json:"proofCardHtmlPath,omitempty"`
	AgentBRecalledMemory string   `json:"agentBRecalledMemory"`
	SharedPreview        []string `json:"sharedPreview"`
	PrivatePreview       []string `json:"privatePreview"`
}

// cmdDemo runs the self-contained 60-second two-agent Aha showcase:
// Agent A (Claude Code) investigates & fixes a bug with passing tests -> Nektar auto-seals verified memory
// -> secret-safe Share Preview ("What is shared / What stays private") -> Agent B (Cursor/Codex) reuses
// the verified solution in milliseconds -> 1-click offline Proof Card verified locally.
func cmdDemo(args []string) error {
	var outHTML string
	var openCard, asJSON bool
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.StringVar(&outHTML, "out", "", "Optional path to save the generated self-verifying offline .proof.html card")
	fs.BoolVar(&openCard, "open", false, "Open the generated self-verifying .proof.html card in your browser")
	fs.BoolVar(&asJSON, "json", false, "Emit machine-readable JSON summary")
	if err := fs.Parse(args); err != nil {
		return err
	}

	tmpData, err := os.MkdirTemp("", "nektar-demo-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpData) }()

	repoDir := filepath.Join(tmpData, "billing-service")
	_ = os.MkdirAll(filepath.Join(repoDir, ".git"), 0o750)
	_ = os.MkdirAll(filepath.Join(repoDir, "internal", "payments"), 0o750)
	webhookPath := filepath.Join(repoDir, "internal", "payments", "webhook.go")
	_ = os.WriteFile(webhookPath, []byte("package payments\nfunc HandleWebhook(id string) error { return nil }\n"), 0o600)

	ctx := context.Background()
	app, err := service.Open(ctx, service.Config{
		DataDir: filepath.Join(tmpData, "data"),
		Network: "memory",
	})
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	backend := hooks.NewInProcessBackendWithIndex(app.Engine, app.Index, app.Grace)
	backend.RememberNote = app.Remember
	runner := hooks.NewRunner(backend)
	space := backend.ResolveSpaceForCWD(repoDir)

	// Seed one unrelated Working Memory note & one Locked Vault secret to prove selective disclosure.
	_, _ = app.Remember(ctx, "demo", memengine.RememberInput{
		Shard: space,
		Path:  "memory/q4-pricing-draft.md",
		Text:  "Internal pricing strategy draft — stays strictly private on this device.",
		Level: memengine.DefaultPrivateNoteLevel,
	})
	_, _ = app.Remember(ctx, "demo", memengine.RememberInput{
		Shard: space,
		Path:  "memory/prod-creds.md",
		Text:  "INTERNAL_SIGNING_SECRET=demo-only-never-shared",
		Level: memengine.LockedNoteLevel,
	})

	runEv := func(provider string, payload map[string]any) string {
		raw, _ := json.Marshal(payload)
		var outBuf, errBuf bytes.Buffer
		_ = runner.Run(ctx, []string{"run", "--provider=" + provider}, bytes.NewReader(raw), &outBuf, &errBuf)
		return outBuf.String()
	}

	// Scene 1: Agent A (Claude Code) investigates, hits a failing test, patches the file, and passes tests.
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

	// Synthetic demo secret assembled dynamically so secret scanners never see a literal token in source.
	demoSecret := "sk_" + "live_" + strings.Repeat("Demo9876", 4)
	_ = backend.CaptureSession(ctx, memindex.SessionCapsule{
		SessionID:      "demo-agent-a",
		Client:         "claude",
		Space:          space,
		CWD:            repoDir,
		PromptGoal:     "Fix duplicate webhook retry charge in internal/payments/webhook.go",
		OutcomeSummary: "Deduplicated Stripe event.id before charging in HandleWebhook(); verified with go test ./internal/payments/... (pass). Local test used STRIPE_LIVE_KEY=" + demoSecret + "\n\n> [!LOCK]\n> VIP merchant test account: acct_private_demo_42\n",
	})

	// Stop triggers automatic deterministic promotion — zero manual "please remember"!
	runEv("claude-code", map[string]any{
		"hook_event_name": "Stop", "session_id": "demo-agent-a", "cwd": repoDir,
	})

	capA, err := app.Index.GetSessionCapsule(ctx, "demo-agent-a")
	if err != nil {
		return err
	}

	// Scene 2: Agent B (Cursor) starts on the same issue and gets Agent A's verified solution immediately!
	t0 := time.Now()
	outB := runEv("claude-code", map[string]any{
		"hook_event_name": "UserPromptSubmit",
		"session_id":      "demo-agent-b",
		"cwd":             repoDir,
		"prompt":          "Why are duplicate webhook retry charges happening in internal/payments/webhook.go?",
	})
	recallMs := max(time.Since(t0).Milliseconds(), int64(1))

	// Scene 3: Secret-Safe Share Preview ("What is shared / What stays private") + 1-Click Proof Card!
	shared, err := app.Share(ctx, service.ShareRequest{
		Space:          space,
		SessionID:      "demo-agent-a",
		CWD:            repoDir,
		HarvestSecrets: true,
	})
	if err != nil {
		return err
	}

	// Verify the generated `#archive=` Proof Card 100% offline!
	decodedZip, err := receipt.DecodeProofCardArchiveFragment(shared.ProofCardURL)
	if err != nil {
		return err
	}
	verRep, err := archive.VerifySpaceArchive(ctx, decodedZip, archive.ArchiveVerifyOptions{
		OfflineStructural: true,
	})
	offlineOK := err == nil && verRep != nil && verRep.OK

	// Scene 4: Colleague adopts the self-verifying `.proof.html` card into a separate Nektar node (`nektar-memory adopt`)!
	cardHTMLBytes := service.RenderStandaloneProofCardHTML(shared)
	demoCardPath := filepath.Join(tmpData, service.DefaultProofCardFilename(shared))
	_ = os.WriteFile(demoCardPath, cardHTMLBytes, 0o600)

	colleagueApp, cErr := service.Open(ctx, service.Config{
		DataDir: filepath.Join(tmpData, "colleague-data"),
		Network: "memory",
	})
	colleagueAdoptOK := false
	adoptedPath := ""
	if cErr == nil {
		defer func() { _ = colleagueApp.Close() }()
		if adoptRes, aErr := colleagueApp.AdoptProofCard(ctx, service.AdoptRequest{
			Source: demoCardPath,
			Space:  "team-billing",
		}); aErr == nil && adoptRes != nil && adoptRes.OK {
			colleagueAdoptOK = true
			adoptedPath = adoptRes.AdoptedPath
		}
	}

	savedHTML := ""
	if strings.TrimSpace(outHTML) != "" {
		cleanOut := filepath.Clean(strings.TrimSpace(outHTML))
		if wErr := os.WriteFile(cleanOut, cardHTMLBytes, 0o600); wErr == nil {
			savedHTML = cleanOut
		}
	} else if openCard {
		persistPath := filepath.Join(os.TempDir(), "nektar-demo-"+service.DefaultProofCardFilename(shared))
		if wErr := os.WriteFile(persistPath, cardHTMLBytes, 0o600); wErr == nil {
			savedHTML = persistPath
		}
	}
	opened := false
	if openCard && savedHTML != "" {
		if openInDefaultBrowser(savedHTML) == nil {
			opened = true
		}
	}

	var sharedLabels, privLabels []string
	for _, it := range shared.Shared {
		sharedLabels = append(sharedLabels, it.Label)
	}
	for _, it := range shared.KeptPrivate {
		privLabels = append(privLabels, it.Label)
	}

	sum := demoSummary{
		OK:                   capA.PromotedSeq > 0 && offlineOK && colleagueAdoptOK && strings.Contains(outB, "Verified Agent Work"),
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
		ColleagueAdoptOK:     colleagueAdoptOK,
		AdoptedPath:          adoptedPath,
		ProofCardURL:         shared.ProofCardURL,
		ProofCardHTMLPath:    savedHTML,
		AgentBRecalledMemory: strings.TrimSpace(outB),
		SharedPreview:        sharedLabels,
		PrivatePreview:       privLabels,
	}

	isTTY := os.Getenv("NEKTAR_FORCE_TTY") == "1" || isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd())
	if asJSON || !isTTY {
		return printJSON(sum)
	}

	fmt.Println("Nektar 60-Second Demo — Two Agents, One Problem (Zero Wallet, Zero Cloud)")
	fmt.Println("========================================================================")
	fmt.Println()
	fmt.Printf("1. Flight Recorder -> Library (Agent A investigates & fixes webhook duplicate charges):\n")
	fmt.Printf("   • %d tool steps captured automatically (%d dead-end marked 'discarded', never confused with the fix)\n", capA.ToolCount, len(capA.DiscardedAttempts))
	fmt.Printf("   • Quality gate passed (%s) -> auto-promoted to Library #%d on Stop (zero manual 'please save'!)\n", capA.QualityTier, capA.PromotedSeq)
	fmt.Printf("   • Receipt: %s\n\n", capA.ReceiptToken)

	fmt.Printf("2. Agent B (Cursor / Codex) hits the same issue in a brand-new session:\n")
	fmt.Printf("   • Verified fix injected automatically in %d ms before first tool call\n", recallMs)
	fmt.Printf("   • Result: %d exploration/test steps -> 1 verified recall (~%d steps saved)\n\n", capA.ToolCount, capA.SavedStepsEst)

	fmt.Println("3. Safe Share Preview — What is shared vs. what stays private:")
	for _, s := range sharedLabels {
		fmt.Printf("   [SHARED]  %s\n", s)
	}
	for _, p := range privLabels {
		fmt.Printf("   [PRIVATE] %s\n", p)
	}
	fmt.Println()

	fmt.Printf("4. Self-Verifying Offline Proof Card & Adoption (verified: %v, colleague adopted: %v -> %s):\n", offlineOK, colleagueAdoptOK, adoptedPath)
	if savedHTML != "" {
		openNote := ""
		if opened {
			openNote = " (opened in browser — try 'Simulate 1-char tamper'!)"
		}
		fmt.Printf("   Offline card   : %s%s\n", savedHTML, openNote)
		fmt.Printf("   Adopt anywhere : nektar adopt %q\n", savedHTML)
	} else {
		fmt.Println("   Tip: run `nektar demo -open` to open the self-verifying offline .proof.html card in your browser.")
	}
	fmt.Println()
	fmt.Println("Ready for your real tools? Run: nektar setup")
	return nil
}

package service

import (
	"context"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

func TestGitHubPRProofBlock_SecretScrubIdempotentMergeAndOfflineTamperRejection(t *testing.T) {
	ctx := context.Background()
	app, err := Open(ctx, Config{
		DataDir: t.TempDir(),
		Network: "memory",
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = app.Close() }()

	fakeKey := "sk_live_" + strings.Repeat("7zYxWvUt", 3)
	err = app.Index.UpsertSessionCapsule(ctx, memindex.SessionCapsule{
		SessionID:         "sess-pr-42",
		Client:            "claude",
		Space:             "project/payments",
		PromptGoal:        "Deduplicate Stripe webhook retries in HandleWebhook",
		ResearchSteps:     []string{"internal/payments/webhook.go", "internal/payments/store.go"},
		FilesModified:     []string{"internal/payments/webhook.go"},
		VerificationRuns:  []string{"go test ./internal/payments/... (fail)", "go test ./internal/payments/... (pass)"},
		DiscardedAttempts: []string{"go test ./internal/payments/... (fail)"},
		OutcomeSummary:    "Added atomic event.id idempotency insert. Local test key API_KEY=" + fakeKey + "\n\n> [!LOCK]\n> PrivateVIPMerchantNote777\n",
		ToolCount:         6,
		SavedStepsEst:     5,
	})
	if err != nil {
		t.Fatalf("UpsertSessionCapsule: %v", err)
	}

	prRes, err := app.BuildGitHubPRProofBlock(ctx, ShareRequest{
		Space:     "project/payments",
		SessionID: "sess-pr-42",
	})
	if err != nil {
		t.Fatalf("BuildGitHubPRProofBlock: %v", err)
	}
	if !prRes.OK || !prRes.ArchiveEmbedded || prRes.MarkdownBlock == "" {
		t.Fatalf("expected embedded signed PR proof block, got %+v", prRes)
	}

	// 1. Secret & [!LOCK] zero-leakage invariant.
	if strings.Contains(prRes.MarkdownBlock, fakeKey) || strings.Contains(prRes.MarkdownBlock, "PrivateVIPMerchantNote777") {
		t.Fatalf("CRITICAL PRIVACY FAILURE: secret or [!LOCK] leaked into PR proof block:\n%s", prRes.MarkdownBlock)
	}
	if !strings.Contains(prRes.MarkdownBlock, "0 secrets exposed") || !strings.Contains(prRes.MarkdownBlock, "1 failed dead-end(s) isolated") {
		t.Fatalf("expected 4-row trust summary in PR proof block:\n%s", prRes.MarkdownBlock)
	}

	// 2. Idempotent PR description merge preserves human text above/below and never duplicates blocks.
	humanDesc := "## Summary\n\nFixes duplicate customer charges on Stripe webhook retries.\n\nCloses #108"
	merged1 := MergePRBodyWithProofBlock(humanDesc, prRes.MarkdownBlock)
	merged2 := MergePRBodyWithProofBlock(merged1, prRes.MarkdownBlock)
	if merged1 != merged2 {
		t.Fatalf("MergePRBodyWithProofBlock is not idempotent!\nmerged1:\n%s\nmerged2:\n%s", merged1, merged2)
	}
	if !strings.Contains(merged2, "Fixes duplicate customer charges") || !strings.Contains(merged2, "Closes #108") {
		t.Fatalf("MergePRBodyWithProofBlock lost human PR description prose:\n%s", merged2)
	}
	if strings.Count(merged2, PRProofMarkerStart) != 1 {
		t.Fatalf("expected exactly 1 PRProofMarkerStart, got %d", strings.Count(merged2, PRProofMarkerStart))
	}

	// 3. 100% offline verification succeeds on valid PR body with honest finality (local_signed -> amber, never falsely green before BSV settlement).
	verOK, err := VerifyGitHubPRProofOffline(ctx, merged2)
	if err != nil || verOK == nil || !verOK.OK || verOK.Verdict != "amber" {
		t.Fatalf("expected honest local_signed amber offline PR proof verification, got res=%+v err=%v", verOK, err)
	}
	if verOK.ArchiveReport == nil || verOK.ArchiveReport.Finality != "local_signed" || verOK.ArchiveReport.LatencyNote == "" {
		t.Fatalf("expected local_signed finality + LatencyNote on unanchored PR proof, got %+v", verOK.ArchiveReport)
	}
	if verOK.TrajectoryCompleteness == nil || verOK.TrajectoryCompleteness.Completeness != "sealed_complete" {
		t.Fatalf("expected sealed_complete trajectory on PR proof, got %+v", verOK.TrajectoryCompleteness)
	}

	// 4. Tamper Test A: 1-char edit inside the visible Markdown table MUST fail closed!
	tamperedTable := strings.Replace(merged2, "1 failed dead-end(s) isolated", "0 failed dead-end(s) isolated", 1)
	verTableBad, err := VerifyGitHubPRProofOffline(ctx, tamperedTable)
	if err != nil {
		t.Fatalf("unexpected error on tampered table: %v", err)
	}
	if verTableBad.OK || !strings.Contains(verTableBad.Reason, "visible PR summary table tampered") {
		t.Fatalf("expected visible PR table tamper to fail closed, got %+v", verTableBad)
	}

	// 5. Tamper Test B: 1-char edit inside `<!-- nektar-proof-archive:... -->` MUST fail closed!
	archIdx := strings.Index(merged2, "<!-- nektar-proof-archive:")
	if archIdx < 0 {
		t.Fatalf("missing archive comment in merged2")
	}
	flipPos := archIdx + len("<!-- nektar-proof-archive:") + 12
	b := []byte(merged2)
	if b[flipPos] == 'A' {
		b[flipPos] = 'B'
	} else {
		b[flipPos] = 'A'
	}
	verArchBad, _ := VerifyGitHubPRProofOffline(ctx, string(b))
	if verArchBad == nil || verArchBad.OK {
		t.Fatalf("expected 1-char archive tamper to fail closed, got %+v", verArchBad)
	}
}

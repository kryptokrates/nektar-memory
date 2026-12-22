package service

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/archive"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

func TestShareTrajectorySessionEndCompletenessAndTruncationRejection(t *testing.T) {
	ctx := context.Background()
	app, err := Open(ctx, Config{DataDir: t.TempDir(), Network: "memory"})
	if err != nil {
		t.Fatalf("open app: %v", err)
	}
	defer func() { _ = app.Close() }()

	capRec := &memindex.SessionCapsule{
		SessionID:        "sess-probity-complete",
		Client:           "claude-code",
		Space:            "probity-demo",
		PromptGoal:       "Fix authentication race condition",
		FilesModified:    []string{"auth.go"},
		VerificationRuns: []string{"go test ./... (pass)"},
		OutcomeSummary:   "Fixed auth race and verified all tests pass.",
		QualityTier:      "practical_verified",
		MemoryLayer:      3,
		SessionClosed:    true,
		Trajectory: []memindex.CapsuleTrajectoryStep{
			{Step: 1, Kind: "research", Tool: "read", Target: "auth.go", Unix: 1766400001},
			{Step: 2, Kind: "file_edit", Tool: "edit", Target: "auth.go", Unix: 1766400002},
			{Step: 3, Kind: "verify_pass", Tool: "shell", Target: "go test ./...", Unix: 1766400003},
		},
	}
	if err := app.Index.UpsertSessionCapsule(ctx, *capRec); err != nil {
		t.Fatalf("upsert capsule: %v", err)
	}

	res, err := app.Share(ctx, ShareRequest{
		Space:     "probity-demo",
		SessionID: capRec.SessionID,
		Title:     "Fix authentication race",
	})
	if err != nil {
		t.Fatalf("share: %v", err)
	}
	if len(res.ArchiveBytes) == 0 {
		t.Fatalf("expected non-empty Proof Card archive")
	}

	// 1. Sealed archive verifies cleanly with completeness == "sealed_complete" (3 steps + session_end).
	arRep, err := archive.VerifySpaceArchive(ctx, res.ArchiveBytes, archive.ArchiveVerifyOptions{
		OfflineStructural: true,
		RequireSignature:  true,
	})
	if err != nil || !arRep.OK {
		t.Fatalf("VerifySpaceArchive failed: err=%v rep=%+v", err, arRep)
	}
	comp, err := VerifyProofArchiveFaithfulnessDetailed(res.ArchiveBytes, arRep, true)
	if err != nil {
		t.Fatalf("expected sealed trajectory to pass strict faithfulness: %v", err)
	}
	if comp.Completeness != "sealed_complete" || comp.TotalSteps != 3 {
		t.Fatalf("expected sealed_complete with 3 steps, got %+v", comp)
	}

	// 2. Truncating the tail (dropping the signed session_end line) must be caught by strict mode.
	truncatedZip := stripLastTraceLineFromZip(t, res.ArchiveBytes)
	compTrunc, truncErr := VerifyProofArchiveFaithfulnessDetailed(truncatedZip, nil, true)
	if truncErr == nil {
		t.Fatalf("expected strict faithfulness check to reject truncated trajectory missing session_end, got %+v", compTrunc)
	}
	if !strings.Contains(strings.ToLower(truncErr.Error()), "unsealed") && !strings.Contains(strings.ToLower(truncErr.Error()), "session_end") {
		t.Fatalf("expected unsealed/session_end error, got %v", truncErr)
	}

	// 3. Dropping a middle step (leaving session_end declaring TotalSteps=3) must fail even non-strictly.
	gapZip := stripMiddleTraceLineFromZip(t, res.ArchiveBytes)
	if _, gapErr := VerifyProofArchiveFaithfulnessDetailed(gapZip, nil, false); gapErr == nil {
		t.Fatalf("expected missing middle trace step to fail closed")
	}
}

func stripLastTraceLineFromZip(t *testing.T, src []byte) []byte {
	t.Helper()
	return rewriteTraceLinesInZip(t, src, func(lines []string) []string {
		if len(lines) <= 1 {
			return lines
		}
		return lines[:len(lines)-1]
	})
}

func stripMiddleTraceLineFromZip(t *testing.T, src []byte) []byte {
	t.Helper()
	return rewriteTraceLinesInZip(t, src, func(lines []string) []string {
		if len(lines) < 3 {
			return lines
		}
		return append(append([]string(nil), lines[:1]...), lines[2:]...)
	})
}

func rewriteTraceLinesInZip(t *testing.T, src []byte, fn func([]string) []string) []byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(src), int64(len(src)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		raw, _ := io.ReadAll(rc)
		_ = rc.Close()
		if strings.HasPrefix(strings.ToLower(f.Name), "traces/") && strings.HasSuffix(strings.ToLower(f.Name), ".jsonl") {
			var lines []string
			for _, ln := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
				if strings.TrimSpace(ln) != "" && json.Valid([]byte(ln)) {
					lines = append(lines, ln)
				}
			}
			raw = []byte(strings.Join(fn(lines), "\n") + "\n")
		}
		w, _ := zw.Create(f.Name)
		_, _ = w.Write(raw)
	}
	_ = zw.Close()
	return out.Bytes()
}

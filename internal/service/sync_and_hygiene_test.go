package service

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/spacesync"

	"github.com/kryptokrates/nektar-core/protocol"
)

func mustDecodeSyncCapB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	return b
}

func openTestMemoryApp(t *testing.T) *App {
	t.Helper()
	app, err := Open(context.Background(), Config{
		Network:  "memory",
		InMemory: true,
	})
	if err != nil {
		t.Fatalf("service.Open: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return app
}

func TestSpaceSyncFilteredDefaultExcludesLockedAndReindexesFTS(t *testing.T) {
	ctx := context.Background()
	appA := openTestMemoryApp(t)
	appB := openTestMemoryApp(t)
	appC := openTestMemoryApp(t)

	const space = "shared-brain"
	if _, err := appA.Remember(ctx, "owner", memengine.RememberInput{
		Shard:  space,
		Path:   "notes/public.md",
		Text:   "Public workflow note: prefer concise bullet summaries.",
		Public: true,
		Level:  0,
	}); err != nil {
		t.Fatalf("Remember Public: %v", err)
	}
	if _, err := appA.Remember(ctx, "owner", memengine.RememberInput{
		Shard: space,
		Path:  "notes/working.md",
		Text:  "Working Memory fix: HandleStripeWebhook deduplicates retry events.",
		Level: 25,
	}); err != nil {
		t.Fatalf("Remember Working: %v", err)
	}
	if _, err := appA.Remember(ctx, "owner", memengine.RememberInput{
		Shard: space,
		Path:  "notes/secret.md",
		Text:  "Private payroll routing IBAN kept in Locked Vault.",
		Level: memengine.LockedNoteLevel,
	}); err != nil {
		t.Fatalf("Remember Locked: %v", err)
	}

	spaces, err := appA.ListSyncableSpaces(ctx)
	if err != nil || len(spaces) != 1 || spaces[0].Space != space {
		t.Fatalf("expected 1 syncable space %q, got %+v err=%v", space, spaces, err)
	}

	// Default sync (includeLockedVault=false): Public + Working Memory sync & index immediately; Locked Vault stays local!
	expDef, err := appA.ExportSpaceSyncCapsule(ctx, space, "", false)
	if err != nil || expDef.HeadCommit == "" {
		t.Fatalf("ExportSpaceSyncCapsule(default): %+v err=%v", expDef, err)
	}
	rawDef := mustDecodeSyncCapB64(t, expDef.CapsuleB64)
	impDef, err := appB.ImportSpaceSyncCapsule(ctx, space, rawDef, expDef.DomainsByHDP, false)
	if err != nil {
		t.Fatalf("ImportSpaceSyncCapsule(default): %v", err)
	}
	if impDef.ImportedFrags != 2 {
		t.Fatalf("expected 2 unlocked fragments on Device B, got %d", impDef.ImportedFrags)
	}

	hitsB, err := appB.Recall(ctx, RecallOptions{
		Space: space,
		Query: "stripe webhook retry",
		Limit: 5,
	})
	if err != nil || len(hitsB) == 0 || hitsB[0].MatchMode != "fts5" {
		t.Fatalf("expected synced note on Device B to hit FTS5 fast-path immediately, got %+v err=%v", hitsB, err)
	}
	lockedB, _ := appB.ListLockedItems(ctx, space)
	if len(lockedB) != 0 {
		t.Fatalf("expected 0 Locked Vault items on Device B under default sync, got %d", len(lockedB))
	}

	// Opt-in sync (includeLockedVault=true): Locked Vault item syncs E2E and re-seals locally on Device C.
	expFull, err := appA.ExportSpaceSyncCapsule(ctx, space, "", true)
	if err != nil {
		t.Fatalf("ExportSpaceSyncCapsule(opt-in): %v", err)
	}
	rawFull := mustDecodeSyncCapB64(t, expFull.CapsuleB64)
	if _, err := appC.ImportSpaceSyncCapsule(ctx, space, rawFull, expFull.DomainsByHDP, true); err != nil {
		t.Fatalf("ImportSpaceSyncCapsule(opt-in): %v", err)
	}
	lockedC, err := appC.ListLockedItems(ctx, space)
	if err != nil || len(lockedC) != 1 {
		t.Fatalf("expected 1 re-sealed Locked Vault item on opted-in Device C, got %+v err=%v", lockedC, err)
	}
}

func TestBranchAwareHybridFastPathAutoSupersessionAndRepeatUnlockAudit(t *testing.T) {
	ctx := context.Background()
	app := openTestMemoryApp(t)
	const space = "hygiene-brain"

	// 1. Auto-supersession on verified same-(file, symbol) pathless fix notes (append-only lineage!).
	r1, err := app.Remember(ctx, "owner", memengine.RememberInput{
		Shard: space,
		Class: "work_proof",
		Text:  "Set timeout to 5s in `VerifySessionCookie` (`internal/auth/jwt.go`).",
		Level: 25,
	})
	if err != nil {
		t.Fatalf("Remember r1: %v", err)
	}
	r2, err := app.Remember(ctx, "owner", memengine.RememberInput{
		Shard: space,
		Class: "work_proof",
		Text:  "Updated timeout to 15s with clock-skew grace in `VerifySessionCookie` (`internal/auth/jwt.go`).",
		Level: 25,
	})
	if err != nil {
		t.Fatalf("Remember r2: %v", err)
	}
	hits, err := app.Recall(ctx, RecallOptions{Space: space, Query: "VerifySessionCookie timeout", Limit: 5})
	if err != nil || len(hits) != 1 || hits[0].Seq != r2.Seq {
		t.Fatalf("expected auto-superseded r1 (#%d) to yield #1 rank exclusively to r2 (#%d), got %+v err=%v", r1.Seq, r2.Seq, hits, err)
	}

	// 2. Non-main branch recall uses FTS5 fast-path (`MatchMode == "fts5"`).
	if _, err := app.Engine.CreateBranch(ctx, space, "feat/branch-fastpath", ""); err != nil {
		t.Fatalf("CreateBranch: %v", err)
	}
	brHits, err := app.Recall(ctx, RecallOptions{
		Space:  space,
		Branch: "feat/branch-fastpath",
		Query:  "clock-skew grace",
		Limit:  5,
	})
	if err != nil || len(brHits) == 0 || brHits[0].MatchMode != "fts5" {
		t.Fatalf("expected non-main branch recall to use FTS5 fast-path, got %+v err=%v", brHits, err)
	}

	// 3. Locked Vault repeat disk-unlock warning + permanent vault_audit_log + HygieneSummary.
	lockedRes, err := app.Remember(ctx, "owner", memengine.RememberInput{
		Shard: space,
		Path:  "vault/recovery.md",
		Text:  "Private hardware wallet seed storage location.",
		Level: memengine.LockedNoteLevel,
	})
	if err != nil {
		t.Fatalf("Remember locked: %v", err)
	}
	matDir := filepath.Join(t.TempDir(), "mat")
	if _, err := app.MaterializeSafe(ctx, MaterializeInput{Space: space, OutPath: matDir, Format: "md"}); err != nil {
		t.Fatalf("MaterializeSafe: %v", err)
	}
	u1, err := app.UnlockItemToDisk(ctx, space, lockedRes.Seq)
	if err != nil || u1.DiskUnlockCount != 1 || u1.RepeatUnlockWarning != "" {
		t.Fatalf("unexpected 1st unlock result: %+v err=%v", u1, err)
	}
	// Remove plain file and re-materialize stub to simulate a second disk unseal.
	_ = os.Remove(u1.DiskPath)
	_, _ = app.MaterializeSafe(ctx, MaterializeInput{Space: space, OutPath: matDir, Format: "md"})
	u2, err := app.UnlockItemToDisk(ctx, space, lockedRes.Seq)
	if err != nil || u2.DiskUnlockCount != 2 || !strings.Contains(u2.RepeatUnlockWarning, "2 times") {
		t.Fatalf("expected repeat disk unlock warning on 2nd unseal, got %+v err=%v", u2, err)
	}

	sum, err := app.HygieneSummary(ctx)
	if err != nil {
		t.Fatalf("HygieneSummary: %v", err)
	}
	if sum.WorkingMemoryNotes != 1 || sum.LockedVaultNotes != 1 || sum.SupersededNotes != 1 || sum.VaultAuditEvents < 2 {
		t.Fatalf("unexpected hygiene summary: %+v", sum)
	}
}

func TestHygieneAndSpaceCountsExcludeToolTraces(t *testing.T) {
	ctx := context.Background()
	app := openTestMemoryApp(t)
	const space = "project/trace-heavy"

	if _, err := app.Remember(ctx, "owner", memengine.RememberInput{
		Shard: space,
		Path:  "notes/fix.md",
		Text:  "Keep SQLite WAL mode enabled on Windows.",
		Level: 25,
	}); err != nil {
		t.Fatalf("Remember note: %v", err)
	}
	// Append 3 background tool-call trace fragments via the real AppendTrace path.
	for i := 0; i < 3; i++ {
		if _, err := app.Engine.AppendTrace(ctx, memengine.AppendTraceInput{
			Space:       space,
			SessionID:   "sess-trace-1",
			Client:      "claude-code",
			EventKind:   protocol.TraceEventPostTool,
			ToolName:    "Bash",
			InputBytes:  []byte("go test ./..."),
			OutputBytes: []byte("ok"),
			Summary:     "tool trace payload",
			Level:       25,
		}); err != nil {
			t.Fatalf("AppendTrace %d: %v", i, err)
		}
	}

	sum, err := app.HygieneSummary(ctx)
	if err != nil {
		t.Fatalf("HygieneSummary: %v", err)
	}
	if sum.WorkingMemoryNotes != 1 {
		t.Fatalf("expected HygieneSummary to exclude trace rows and count only 1 Working Memory note, got %+v", sum)
	}

	counts := spacesync.ComputeAllSpaceCounts(ctx, app.DB)
	got := counts[space]
	if got.NoteCount != 1 || got.TraceCount != 3 {
		t.Fatalf("expected NoteCount=1 TraceCount=3, got %+v", got)
	}

	notes, err := app.Recall(ctx, RecallOptions{Space: space, Limit: 50, OwnerView: true, AllowUnanchoredDraft: true, IncludeLocked: true})
	if err != nil || len(notes) != 1 {
		t.Fatalf("expected 1 recalled note, got %d err=%v", len(notes), err)
	}
	stats := spacesync.ComputeSpaceNotesStats(ctx, app.Engine, app.DB, app.Port, space, notes)
	if stats.ActiveNotes != 1 || stats.ReadableNotes != 1 || stats.TraceCount != 3 || stats.OtherWalletNotes != 0 {
		t.Fatalf("unexpected SpaceNotesStats: %+v", stats)
	}

	// Simulate an active note sealed under a different wallet/signer key (e.g. Metanet Desktop vs embedded):
	// SpaceNotesStats must count it under OtherWalletNotes with its short signer prefix.
	otherPub := "03cb60410881000000000000000000000000000000000000000000000000000001"
	otherProv := core.SerializeProvenance(core.Provenance{
		Source:    "client-wallet",
		Time:      1797349641,
		SignerPub: otherPub,
	})
	if _, _, err := app.DB.AppendFragment(store.FragmentRecord{
		Shard:       space,
		HDP:         strings.Repeat("a", 64),
		Leaf:        strings.Repeat("b", 64),
		Provenance:  otherProv,
		Level:       80,
		Class:       "general",
		RecordClass: core.RecordClassFragment,
		BatchN:      -1,
		LeafIndex:   -1,
	}); err != nil {
		t.Fatalf("AppendFragment other-wallet: %v", err)
	}
	statsAfter := spacesync.ComputeSpaceNotesStats(ctx, app.Engine, app.DB, app.Port, space, notes)
	if statsAfter.ActiveNotes != 2 || statsAfter.ReadableNotes != 1 || statsAfter.OtherWalletNotes != 1 || len(statsAfter.OtherWalletSigners) != 1 || statsAfter.OtherWalletSigners[0] != "03cb60410881" {
		t.Fatalf("expected OtherWalletNotes=1 with signer prefix 03cb60410881, got %+v", statsAfter)
	}
}

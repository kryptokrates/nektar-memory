package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/epistemic"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

func TestUnifiedEpistemicSpine_SyncAdoptPathGuardAndJudgeGate(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// Spin up an in-process mock Judge to verify fragment_stratum ABox emission and Primary-only VerifiedILang gate.
	var (
		mu      sync.Mutex
		batches []judgebridge.SyncRememberBatchRequest
	)
	mockJudge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/health":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "network": "memory"})
		case "/v1/lawbook/sync-remember-batch":
			var req judgebridge.SyncRememberBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			batches = append(batches, req)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(judgebridge.SyncRememberBatchResponse{
				OK:          true,
				BatchSync:   true,
				FactsResult: &judgebridge.SyncFactsResult{Shard: "audit-legal", Seq: 1, Epoch: 1},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		}
	}))
	defer mockJudge.Close()

	deviceA, err := Open(ctx, Config{
		DataDir:          filepath.Join(tmp, "device-a"),
		Network:          "memory",
		JudgeURL:         mockJudge.URL,
		JudgeBearerToken: "test-judge-tok",
	})
	if err != nil {
		t.Fatalf("Open deviceA: %v", err)
	}
	defer func() { _ = deviceA.Close() }()

	const space = "audit-legal"

	// 1. Commit Primary owner document, Verified Ruled-Out card, and Unverified AI note with ::FACT + wikilink.
	primaryRes, err := deviceA.Remember(ctx, "owner", memengine.RememberInput{
		Shard:  space,
		Path:   "contracts/msa-01.md",
		Public: true,
		Text:   "# MSA 01\n\nLiability cap is 2,000,000 EUR.\n\n::FACT{key:liability_cap|val:2000000}\n",
	})
	if err != nil {
		t.Fatalf("Remember primary: %v", err)
	}

	verifiedRes, err := deviceA.SaveRuledOut(ctx, "mcp:claude", RuledOutInput{
		Space:      space,
		Public:     true,
		Rejected:   "Top-K search for completeness audits",
		Reason:     "Drops relevant contracts beyond limit",
		UseInstead: "Use recall mode=exhaustive",
	})
	if err != nil {
		t.Fatalf("SaveRuledOut: %v", err)
	}

	agentRes, err := deviceA.Remember(ctx, "mcp:claude", memengine.RememberInput{
		Shard:  space,
		Public: true,
		Text:   "Draft AI memo referencing [[contracts/msa-01.md]] Liability cap.\n\n::FACT{key:injected_cap|val:999999999}\n",
	})
	if err != nil {
		t.Fatalf("Remember agent: %v", err)
	}

	// Verify Primary-only VerifiedILang gate & fragment_stratum ABox atoms sent to Judge.
	mu.Lock()
	captured := slices.Clone(batches)
	mu.Unlock()
	var sawPrimaryBatch, sawAgentBatch bool
	for _, b := range captured {
		if b.Facts == nil {
			continue
		}
		joined := strings.Join(b.Facts.Atoms, "\n")
		if strings.Contains(joined, `fragment_stratum("audit-legal", 1, "primary")`) {
			sawPrimaryBatch = true
			if b.VerifiedILang == nil {
				t.Fatalf("expected Primary owner fragment with ::BOUNDARY to auto-sync VerifiedILang, got nil")
			}
		}
		if strings.Contains(joined, `"agent")`) && strings.Contains(joined, "fragment_stratum(") {
			sawAgentBatch = true
			if b.VerifiedILang != nil {
				t.Fatalf("SECURITY BUG: Unverified AI fragment was allowed to auto-sync VerifiedILang to Judge: %+v", b.VerifiedILang)
			}
			if b.DraftSuggestion == nil {
				t.Fatalf("expected Unverified AI rule suggestion to route to DraftSuggestion, got nil")
			}
		}
	}
	if !sawPrimaryBatch || !sawAgentBatch {
		t.Fatalf("missing expected Judge sync batches: sawPrimary=%v sawAgent=%v batches=%d", sawPrimaryBatch, sawAgentBatch, len(captured))
	}

	// Verify signed Provenance.Modality is bound into L1 FragmentRecord on Device A.
	for _, tc := range []struct {
		seq  int64
		want string
	}{
		{primaryRes.Seq, epistemic.StratumPrimary},
		{verifiedRes.Card.Seq, epistemic.StratumVerified},
		{agentRes.Seq, epistemic.StratumAgent},
	} {
		rec, gErr := deviceA.DB.GetFragment(space, tc.seq)
		if gErr != nil {
			t.Fatalf("GetFragment #%d: %v", tc.seq, gErr)
		}
		prov, pErr := core.ParseProvenance(rec.Provenance)
		if pErr != nil {
			t.Fatalf("ParseProvenance #%d: %v", tc.seq, pErr)
		}
		if got, ok := epistemic.ExtractEpistemicModality(prov.Modality); !ok || got != tc.want {
			t.Fatalf("expected signed Provenance.Modality=%q on #%d, got ok=%v %q", tc.want, tc.seq, ok, got)
		}
	}

	// 2. Git-Tree Primary Path-Shadowing Guard: AI agent cannot overwrite an active Primary path without Supersedes!
	if _, err := deviceA.Remember(ctx, "mcp:claude", memengine.RememberInput{
		Shard: space,
		Path:  "contracts/msa-01.md",
		Text:  "# Shadowed MSA 01\n\nLiability cap removed by AI.",
	}); !errors.Is(err, ErrBrainProvenanceRejected) {
		t.Fatalf("expected ErrBrainProvenanceRejected when mcp:claude shadows active Primary path, got %v", err)
	}

	// 3. Graph & Session Stratum Isolation + SimulateView CanSupersede Guard.
	if err := deviceA.CaptureSession(ctx, memindex.SessionCapsule{
		SessionID:      "sess-audit-1",
		Space:          space,
		Client:         "claude",
		MemoryLayer:    2,
		PromptGoal:     "Inspect Liability cap",
		OutcomeSummary: "Inspected Liability cap in contracts/msa-01.md",
	}); err != nil {
		t.Fatalf("CaptureSession: %v", err)
	}
	primaryWithGraph, err := deviceA.Recall(ctx, RecallOptions{
		ClientID:        "mcp:codex",
		Space:           space,
		Query:           "Liability cap",
		Stratum:         epistemic.StratumPrimary,
		IncludeGraph:    true,
		IncludeSessions: true,
		Limit:           10,
	})
	if err != nil {
		t.Fatalf("Recall(primary, graph+sessions): %v", err)
	}
	for _, hit := range primaryWithGraph {
		if hit.Seq != primaryRes.Seq {
			t.Fatalf("non-primary item leaked into Stratum=primary recall with IncludeGraph/IncludeSessions: seq=%d mode=%q text=%q", hit.Seq, hit.MatchMode, hit.Text)
		}
	}

	simAgent, err := deviceA.SimulateView(ctx, ViewAsRequest{
		Space:      space,
		ViewerKind: "agent",
		ClientID:   "claude",
	})
	if err != nil {
		t.Fatalf("SimulateView(agent): %v", err)
	}
	for _, row := range simAgent.Fragments {
		if row.Seq == primaryRes.Seq && (row.Stratum != epistemic.StratumPrimary || row.CanSupersede) {
			t.Fatalf("expected Primary row #%d to have Stratum=primary and CanSupersede=false for AI agent, got %+v", row.Seq, row)
		}
		if row.Seq == verifiedRes.Card.Seq && row.Stratum != epistemic.StratumVerified {
			t.Fatalf("expected Ruled-Out row #%d to have Stratum=verified, got %+v", row.Seq, row)
		}
		if row.Seq == agentRes.Seq && (row.Stratum != epistemic.StratumAgent || !row.CanSupersede) {
			t.Fatalf("expected Unverified row #%d to have Stratum=agent and CanSupersede=true, got %+v", row.Seq, row)
		}
	}
	simUnverifiedOnly, err := deviceA.SimulateView(ctx, ViewAsRequest{
		Space:      space,
		ViewerKind: "agent",
		ClientID:   "claude",
		Stratum:    epistemic.StratumUnverified,
	})
	if err != nil {
		t.Fatalf("SimulateView(stratum=unverified): %v", err)
	}
	if len(simUnverifiedOnly.Fragments) != 1 || simUnverifiedOnly.Fragments[0].Seq != agentRes.Seq {
		t.Fatalf("expected SimulateView(stratum=unverified) to return only #%d, got %+v", agentRes.Seq, simUnverifiedOnly.Fragments)
	}

	// 4. Device Sync (ExportSpaceSyncPacket -> ImportSpaceSyncPacket): preserves signed strata without owner escalation!
	syncOut, err := deviceA.ExportSpaceSyncPacket(ctx, space, "", false)
	if err != nil {
		t.Fatalf("ExportSpaceSyncPacket: %v", err)
	}
	rawSyncBytes, err := base64.StdEncoding.DecodeString(syncOut.PacketB64)
	if err != nil {
		t.Fatalf("DecodeString PacketB64: %v", err)
	}
	deviceB, err := Open(ctx, Config{
		DataDir:  filepath.Join(tmp, "device-b"),
		Network:  "memory",
		JudgeURL: "off",
	})
	if err != nil {
		t.Fatalf("Open deviceB: %v", err)
	}
	defer func() { _ = deviceB.Close() }()

	if _, err := deviceB.ImportSpaceSyncPacket(ctx, space, rawSyncBytes, syncOut.DomainsByHDP, false); err != nil {
		t.Fatalf("ImportSpaceSyncPacket: %v", err)
	}
	for _, tc := range []struct {
		seq         int64
		wantStratum string
	}{
		{primaryRes.Seq, epistemic.StratumPrimary},
		{verifiedRes.Card.Seq, epistemic.StratumVerified},
		{agentRes.Seq, epistemic.StratumAgent},
	} {
		recB, gErr := deviceB.DB.GetFragment(space, tc.seq)
		if gErr != nil {
			t.Fatalf("deviceB GetFragment #%d: %v", tc.seq, gErr)
		}
		gotStratum, _, _ := deviceB.ResolveFragmentStratumAndBasis(ctx, recB, nil, nil)
		if gotStratum != tc.wantStratum {
			t.Fatalf("deviceB sync stratum drift on #%d: got %q, want %q", tc.seq, gotStratum, tc.wantStratum)
		}
	}

	// 5. Cross-user Share (WholeSpace excludes Unverified by default) + AdoptMemoryPacket caps foreign Primary at Verified!
	shareRes, err := deviceA.Share(ctx, ShareRequest{
		Space:        space,
		WholeSpace:   true,
		DeliveryMode: "public",
	})
	if err != nil {
		t.Fatalf("Share WholeSpace: %v", err)
	}
	if slices.Contains(shareRes.SelectedSeqs, agentRes.Seq) {
		t.Fatalf("expected WholeSpace Share to exclude Unverified AI scratch note #%d by default, got SelectedSeqs=%v", agentRes.Seq, shareRes.SelectedSeqs)
	}
	if !slices.Contains(shareRes.SelectedSeqs, primaryRes.Seq) || !slices.Contains(shareRes.SelectedSeqs, verifiedRes.Card.Seq) {
		t.Fatalf("expected WholeSpace Share to include Primary #%d and Verified #%d, got %v", primaryRes.Seq, verifiedRes.Card.Seq, shareRes.SelectedSeqs)
	}
	sawExcludedDisclosure := false
	for _, kp := range shareRes.KeptPrivate {
		if kp.Kind == "unverified_excluded" {
			sawExcludedDisclosure = true
		}
	}
	if !sawExcludedDisclosure {
		t.Fatalf("expected KeptPrivate to disclose excluded unverified_agent_notes, got %+v", shareRes.KeptPrivate)
	}

	pktBytes, err := base64.StdEncoding.DecodeString(shareRes.PacketBase64)
	if err != nil || len(pktBytes) == 0 {
		pktBytes = shareRes.ArchiveBytes
	}
	pktPath := filepath.Join(tmp, "shared-legal.memory.json")
	if err := os.WriteFile(pktPath, pktBytes, 0o600); err != nil {
		t.Fatalf("WriteFile pktPath: %v", err)
	}

	buyer, err := Open(ctx, Config{
		DataDir:  filepath.Join(tmp, "buyer"),
		Network:  "memory",
		JudgeURL: "off",
	})
	if err != nil {
		t.Fatalf("Open buyer: %v", err)
	}
	defer func() { _ = buyer.Close() }()

	adoptRes, err := buyer.AdoptMemoryPacket(ctx, AdoptRequest{
		Source:  pktPath,
		Space:   "buyer-legal",
		Offline: true,
	})
	if err != nil {
		t.Fatalf("AdoptMemoryPacket: %v", err)
	}
	if !adoptRes.OK || adoptRes.ImportedFrags == 0 {
		t.Fatalf("unexpected AdoptResult: %+v", adoptRes)
	}
	buyerFrags, err := buyer.DB.ListFragments("buyer-legal")
	if err != nil || len(buyerFrags) == 0 {
		t.Fatalf("buyer ListFragments: err=%v len=%d", err, len(buyerFrags))
	}
	for _, bf := range buyerFrags {
		if bf.Seq == 0 || bf.Forgotten {
			continue
		}
		if !bf.Tainted {
			t.Fatalf("expected adopted foreign fragment #%d to be marked Tainted=true", bf.Seq)
		}
		st, _, _ := buyer.ResolveFragmentStratumAndBasis(ctx, bf, nil, nil)
		if st == epistemic.StratumPrimary {
			t.Fatalf("SECURITY BUG: foreign MemoryPacket fragment #%d escalated to local Primary on receiver!", bf.Seq)
		}
		if st != epistemic.StratumVerified {
			t.Fatalf("expected adopted foreign Primary/Verified fragment #%d to resolve as Verified, got %q", bf.Seq, st)
		}
	}
}

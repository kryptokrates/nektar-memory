package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/kryptokrates/nektar-core/memengine"
)

func TestAdoptMemoryPacketOnlyAndRejectsReceiptAndLegacy(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// 1. .receipt.json MUST be rejected fail-closed as verify-only.
	rcptPath := filepath.Join(tmp, "verdict.receipt.json")
	if err := os.WriteFile(rcptPath, []byte(`{"receiptToken":"nektarr1.abc","receipt":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	buyer, err := Open(ctx, Config{DataDir: filepath.Join(tmp, "buyer"), Network: "memory", JudgeURL: "off"})
	if err != nil {
		t.Fatalf("Open buyer: %v", err)
	}
	defer func() { _ = buyer.Close() }()
	if _, err := buyer.AdoptMemoryPacket(ctx, AdoptRequest{Source: rcptPath, Space: "inbox", Offline: true}); !errors.Is(err, ErrAdoptReceiptVerifyOnly) {
		t.Fatalf("expected .receipt.json rejected with ErrAdoptReceiptVerifyOnly, got %v", err)
	}

	// 2. Legacy nektar-bundle/json MUST be rejected fail-closed.
	legacyPath := filepath.Join(tmp, "old.json")
	if err := os.WriteFile(legacyPath, []byte(`{"format":"nektar-bundle/json"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := buyer.AdoptMemoryPacket(ctx, AdoptRequest{Source: legacyPath, Space: "inbox", Offline: true}); !errors.Is(err, ErrAdoptInvalidProof) {
		t.Fatalf("expected legacy bundle rejected with ErrAdoptInvalidProof, got %v", err)
	}

	// 3. Valid MemoryPacket from seller adopts cleanly (offline reports UNCHECKED_OFFLINE).
	seller, err := Open(ctx, Config{DataDir: filepath.Join(tmp, "seller"), Network: "memory", JudgeURL: "off"})
	if err != nil {
		t.Fatalf("Open seller: %v", err)
	}
	defer func() { _ = seller.Close() }()
	if _, err := seller.Remember(ctx, "owner", memengine.RememberInput{
		Shard: "seller/tips", Path: "tip.md", Text: "# Clean Tip\nUse WAL mode.", Public: true,
	}); err != nil {
		t.Fatal(err)
	}
	_, _, pktBytes, err := seller.Engine.ExportMemoryPacket(ctx, memengine.ForwardMemoryPacketOpts{Repo: "seller/tips", Branch: "main"})
	if err != nil {
		t.Fatalf("ExportMemoryPacket: %v", err)
	}
	pktPath := filepath.Join(tmp, "tip.memory.json")
	if err := os.WriteFile(pktPath, pktBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := buyer.AdoptMemoryPacket(ctx, AdoptRequest{Source: pktPath, Space: "buyer/inbox", Offline: true})
	if err != nil {
		t.Fatalf("AdoptMemoryPacket offline failed: %v", err)
	}
	if res.Kind != "memory-packet" || res.FreshnessStatus != "UNCHECKED_OFFLINE" || res.HopCount != 1 {
		t.Fatalf("unexpected adopt result: %+v", res)
	}

	// 4. Online without configured/reachable Judge MUST fail closed with ErrAdoptFreshnessUnavailable!
	if _, err := buyer.AdoptMemoryPacket(ctx, AdoptRequest{Source: pktPath, Space: "buyer/inbox-unavail", Offline: false}); !errors.Is(err, ErrAdoptFreshnessUnavailable) {
		t.Fatalf("expected unconfigured online adopt to fail closed with ErrAdoptFreshnessUnavailable, got %v", err)
	}

	// 5. Online freshness check carries Bearer auth + cross-machine fields and rejects SUPERSEDED with ErrAdoptOutdated!
	const bearerTok = "test-judge-bearer-991"
	var gotAuth string
	var gotPayload map[string]any
	freshSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&gotPayload)
		if gotAuth != "Bearer "+bearerTok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "SUPERSEDED", "summary": "replaced by newer fragment"})
	}))
	defer freshSrv.Close()
	t.Setenv("NEKTAR_JUDGE_URL", freshSrv.URL)
	t.Setenv("NEKTAR_HTTP_TOKEN", bearerTok)
	if _, err := buyer.AdoptMemoryPacket(ctx, AdoptRequest{Source: pktPath, Space: "buyer/inbox2", Offline: false}); !errors.Is(err, ErrAdoptOutdated) {
		t.Fatalf("expected SUPERSEDED MemoryPacket rejected with ErrAdoptOutdated, got %v", err)
	}
	if gotPayload["oldLeafHex"] == "" {
		t.Fatalf("expected freshness request to include oldLeafHex, got %+v", gotPayload)
	}
}

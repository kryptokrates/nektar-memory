//go:build live_mainnet

package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/discovery"
	"github.com/kryptokrates/nektar-core/memengine"

	"github.com/kryptokrates/nektar-memory/internal/service"
)

// TestLiveMainnetZeroSatSponsoredNotarizationAndQuorum proves end-to-end Mainnet readiness
// for a fresh 0-sat nektar-memory / Hermes user:
//  1. 2-of-3 live Mainnet PoW Header Quorum > 900,000 via nektar-core/chain.
//  2. Live Mainnet seed hubs (overlay.nektar.run + overlay2.nektar.run) healthy & /metrics locked.
//  3. Fresh 0-sat Mainnet nektar-memory node commits a Markdown note, notarizes its 32-byte
//     Merkle root via 0-sat BRC-104 Sponsored Notarization on https://overlay.nektar.run/v1/notarize/root,
//     exports a standalone .zip Open Memory Archive, and verifies it 100% offline.
//
// Run explicitly:
//
//	go test -tags=live_mainnet -v -run TestLiveMainnetZeroSatSponsoredNotarizationAndQuorum ./internal/e2e
func TestLiveMainnetZeroSatSponsoredNotarizationAndQuorum(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// 1. Live Mainnet 2-of-3 PoW header witness quorum.
	hdrSpec := chain.DefaultHeaderSources("main")
	settleSpec := chain.DefaultSettleSpec("main")
	wt, err := chain.NewWitnessedTrackerFromSpec("main", hdrSpec, "woc:main", settleSpec, nil)
	if err != nil {
		t.Fatalf("NewWitnessedTrackerFromSpec(main): %v", err)
	}
	tip, err := wt.CurrentHeight(ctx)
	if err != nil {
		t.Fatalf("live mainnet CurrentHeight: %v", err)
	}
	if tip < 900_000 {
		t.Fatalf("unexpectedly low mainnet tip %d", tip)
	}
	t.Logf("Mainnet PoW quorum OK: tip=%d", tip)

	// 2. Verify Mainnet seed hubs directly.
	hc := &http.Client{Timeout: 12 * time.Second}
	seeds := discovery.DefaultSeedHosts("main")
	if len(seeds) == 0 {
		t.Fatal("DefaultSeedHosts(main) returned empty")
	}
	for _, base := range seeds {
		resp, err := hc.Get(base + "/readyz")
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("Mainnet hub %s/readyz failed: resp=%v err=%v", base, resp, err)
		}
		_ = resp.Body.Close()
		mResp, err := hc.Get(base + "/metrics")
		if err != nil {
			t.Fatalf("GET %s/metrics: %v", base, err)
		}
		_ = mResp.Body.Close()
		if mResp.StatusCode == http.StatusOK {
			t.Fatalf("SECURITY: public %s/metrics returned 200", base)
		}
		t.Logf("Mainnet hub OK: %s (/readyz=200, /metrics=%d)", base, mResp.StatusCode)
	}

	// 3. Fresh 0-sat Mainnet nektar-memory node -> real 0-sat BRC-104 Sponsored Notarization!
	app, err := service.Open(ctx, service.Config{
		DataDir: t.TempDir(),
		Network: "main",
	})
	if err != nil {
		t.Fatalf("service.Open(main): %v", err)
	}
	defer func() { _ = app.Close() }()

	if bal := app.Port.BalanceSats(); bal != 0 {
		t.Fatalf("expected fresh 0-sat wallet, got %d sats", bal)
	}

	rem, err := app.Remember(ctx, "hermes", memengine.RememberInput{
		Shard: "mainnet-sponsor-probe",
		Path:  "memory/mainnet_probe.md",
		Text:  "Live Mainnet 0-sat BRC-104 Sponsored Notarization probe from nektar-memory v0.3.0.",
		Level: memengine.DefaultPrivateNoteLevel,
	})
	if err != nil {
		t.Fatalf("Remember(main): %v", err)
	}
	t.Logf("Committed local Mainnet note seq=%d leaf=%s", rem.Seq, rem.Leaf)

	batch, err := app.Engine.AnchorShard(ctx, "mainnet-sponsor-probe")
	if err != nil {
		t.Fatalf("0-sat Mainnet Sponsored Notarization AnchorShard failed: %v", err)
	}
	bJSON, _ := json.Marshal(batch)
	if strings.TrimSpace(batch.TxID) == "" {
		t.Fatalf("expected non-empty Mainnet sponsored txid, got %s", string(bJSON))
	}
	t.Logf("0-sat Mainnet Sponsored Notarization SUCCEEDED! txid=%s batch=%s", batch.TxID, string(bJSON))

	// 4. Export Open Memory Archive (.zip) and verify 100% offline.
	zipBytes, _, err := app.ExportSpaceArchive(ctx, "mainnet-sponsor-probe", "main", "owner", true)
	if err != nil {
		t.Fatalf("ExportSpaceArchive(main): %v", err)
	}
	ver, err := app.VerifyArchiveBytes(ctx, zipBytes)
	if err != nil || !ver.OK {
		t.Fatalf("VerifyArchiveBytes(main sponsored): ver=%+v err=%v", ver, err)
	}
	t.Logf("Offline verification of Mainnet-notarized .zip archive PASSED! verdict=%s", ver.Verdict)
}

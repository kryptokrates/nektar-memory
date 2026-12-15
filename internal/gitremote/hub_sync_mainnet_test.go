package gitremote

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lightwebinc/bcommon/cbor"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func TestParseLookupAnswerSpaceHeads_RealMarketEventWireFormat(t *testing.T) {
	ctx := context.Background()
	app, err := service.Open(ctx, service.Config{DataDir: t.TempDir(), Network: "memory", InMemory: true})
	if err != nil {
		t.Fatalf("service.Open: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	rootSum := sha256.Sum256([]byte("chirp-root-payload"))
	rootHex := hex.EncodeToString(rootSum[:])
	zipSum := sha256.Sum256([]byte("zip-archive-bytes"))
	zipHex := hex.EncodeToString(zipSum[:])
	shardDomain := gitRemoteShardPrefix + "mainnet-gasp-proof"
	now := time.Now()
	ad := bstack.LawBookReleaseAd{
		ReleaseID:     "gitremote:mainnet-gasp-proof:main:1",
		Pub:           app.Port.IdentityPubHex(),
		Net:           "main",
		Shard:         shardDomain,
		ABoxRoot:      zipHex,
		RulesRoot:     rootHex,
		BstoreHashHex: rootHex,
		Exp:           now.Add(24 * time.Hour).UnixMilli(),
		Extra: []cbor.Pair{
			{Key: extKeyGitBranch, Val: "main"},
			{Key: extKeyGitSourceHub, Val: "https://overlay.nektar.run"},
			{Key: extKeyGitPushedAtUnix, Val: now.Unix()},
		},
	}
	rawCBOR, err := ad.EncodeCanonicalCBOR()
	if err != nil {
		t.Fatalf("EncodeCanonicalCBOR: %v", err)
	}
	sigHex, err := bstack.SignArtifactRawWithWallet(ctx, app.Port.WalletInterface(), ad.DomainTag(), rawCBOR)
	if err != nil {
		t.Fatalf("SignArtifactRawWithWallet: %v", err)
	}
	payload, err := bstack.NewLawBookReleasePayload(bstack.SignedLawBookRelease{
		Release: ad,
		Sig:     sigHex,
		RawCBOR: rawCBOR,
	})
	if err != nil {
		t.Fatalf("NewLawBookReleasePayload: %v", err)
	}
	payloadBytes, err := bstack.EncodePayload(payload)
	if err != nil {
		t.Fatalf("EncodePayload: %v", err)
	}
	beef, err := mintGitRemoteCarrierBEEF(ctx, app, payloadBytes)
	if err != nil {
		t.Fatalf("mintGitRemoteCarrierBEEF: %v", err)
	}

	// Exact JSON wire format returned by live `https://overlay.nektar.run/lookup` (`ls_nektar`):
	// `{"type":"freeform","result":[bstack.MarketEvent]}` with `"beef"` + `"payload"` (NOT beefBase64/bodyB64!).
	wireResp, err := json.Marshal(map[string]any{
		"type": "freeform",
		"result": []bstack.MarketEvent{{
			Seq:        1,
			Topic:      bstack.LaneOf("main", shardDomain),
			TxID:       strings.Repeat("a", 64),
			Vout:       0,
			AdmittedAt: now.UnixMilli(),
			Payload:    payload,
			BEEF:       beef,
		}},
	})
	if err != nil {
		t.Fatalf("marshal MarketEvent lookup response: %v", err)
	}

	heads := parseLookupAnswerSpaceHeads(wireResp, shardDomain)
	if len(heads) != 1 {
		t.Fatalf("expected 1 parsed head from live MarketEvent format, got %d", len(heads))
	}
	if heads[0].ChirpRootHex != rootHex || heads[0].Branch != "main" || heads[0].SourceHubURL != "https://overlay.nektar.run" {
		t.Fatalf("unexpected parsed head: %+v", heads[0])
	}

	// Slim MarketEvent (BEEF omitted, only verified signed payload present) must ALSO verify & parse!
	slimResp, err := json.Marshal(map[string]any{
		"type": "freeform",
		"result": []bstack.MarketEvent{{
			Seq:     2,
			Topic:   bstack.LaneOf("main", shardDomain),
			TxID:    strings.Repeat("b", 64),
			Vout:    0,
			Payload: payload,
		}},
	})
	if err != nil {
		t.Fatalf("marshal slim lookup response: %v", err)
	}
	slimHeads := parseLookupAnswerSpaceHeads(slimResp, shardDomain)
	if len(slimHeads) != 1 || slimHeads[0].ChirpRootHex != rootHex {
		t.Fatalf("expected slim MarketEvent payload to verify and parse, got %+v", slimHeads)
	}
}

func TestVerifyHubSubmitSTEAK_RejectsZeroAdmitted(t *testing.T) {
	topic := "tm_nektar_main_a"
	if err := verifyHubSubmitSTEAK(topic, []byte(`{"tm_nektar_main_a":{"outputsToAdmit":[0]}}`)); err != nil {
		t.Fatalf("valid admitted STEAK should pass: %v", err)
	}
	if err := verifyHubSubmitSTEAK(topic, []byte(`{"tm_nektar_main_a":{"outputsToAdmit":[]}}`)); err == nil {
		t.Fatal("expected zero-admitted STEAK to return error")
	}
	if err := verifyHubSubmitSTEAK(topic, []byte(`{"tm_nektar_main_b":{"outputsToAdmit":[]}}`)); err == nil {
		t.Fatal("expected other-topic zero-admitted STEAK to return error")
	}
}

func TestMintGitRemoteCarrierBEEF_LiveUnfundedNeverEmitsSynthetic(t *testing.T) {
	ctx := context.Background()
	app, err := service.Open(ctx, service.Config{DataDir: t.TempDir(), Network: "memory", InMemory: true})
	if err != nil {
		t.Fatalf("service.Open: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	// Simulate an unfunded live network by setting Network="main" with an empty/failing funding balance.
	// Note: app.Port is in memory mode with coins; verify our sentinel error behavior when Network=="main"
	// by opening an isolated zero-balance testnet app with no BSV Desktop.
	liveApp, err := service.Open(ctx, service.Config{DataDir: t.TempDir(), Network: "testnet"})
	if err != nil {
		t.Fatalf("service.Open(testnet): %v", err)
	}
	t.Cleanup(func() { _ = liveApp.Close() })
	_, mErr := mintGitRemoteCarrierBEEF(ctx, liveApp, []byte("test-payload"))
	if !errors.Is(mErr, errLiveCarrierUnfunded) {
		t.Fatalf("expected errLiveCarrierUnfunded on unfunded live testnet, got %v", mErr)
	}
}

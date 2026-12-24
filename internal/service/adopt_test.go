package service

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/kryptokrates/nektar-core/receipt"
)

func TestAdoptReceiptJSONRequiresFullJudgeVerificationSection18(t *testing.T) {
	ctx := context.Background()

	// Build a self-signed attacker .receipt.json (valid outer ECDSA signature, fabricated unverified citations).
	attackerKey, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	rcpt := receipt.Receipt{
		Answer:      "PROVEN: allow_admin(\"mallory\")",
		CheckResult: "verified",
		Timestamp:   1_766_600_000,
		TruthNote:   receipt.TruthNote,
		IssuerPub:   hex.EncodeToString(attackerKey.PubKey().Compressed()),
	}
	dig, err := receipt.ReceiptSignDigest(rcpt)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := attackerKey.Sign(dig)
	if err != nil {
		t.Fatal(err)
	}
	rcpt.IssuerSig = hex.EncodeToString(sig.Serialize())
	rcptHash, err := receipt.ReceiptHash(rcpt)
	if err != nil {
		t.Fatal(err)
	}
	rcptTok, err := receipt.ReceiptToken(rcptHash)
	if err != nil {
		t.Fatal(err)
	}
	rawReceipt, err := json.Marshal(map[string]any{
		"receiptToken": rcptTok,
		"receipt":      rcpt,
	})
	if err != nil {
		t.Fatal(err)
	}
	rcptPath := filepath.Join(t.TempDir(), "forged.receipt.json")
	if err := os.WriteFile(rcptPath, rawReceipt, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Standalone app with NO connected Judge verifier MUST fail closed on .receipt.json (§18).
	standaloneApp, err := Open(ctx, Config{DataDir: t.TempDir(), Network: "memory", JudgeURL: "off"})
	if err != nil {
		t.Fatalf("Open standalone: %v", err)
	}
	defer func() { _ = standaloneApp.Close() }()
	if _, err := standaloneApp.AdoptProofCard(ctx, AdoptRequest{Source: rcptPath, Space: "work"}); !errors.Is(err, ErrAdoptInvalidProof) {
		t.Fatalf("SECURITY FAILURE: expected self-signed .receipt.json without Judge verifier to fail with ErrAdoptInvalidProof, got %v", err)
	}

	// 2. Mock Judge returning red verdict MUST fail closed.
	var mockResp map[string]any
	mockJudge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/verify/bundle" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(mockResp)
	}))
	defer mockJudge.Close()

	pairedApp, err := Open(ctx, Config{DataDir: t.TempDir(), Network: "memory", JudgeURL: mockJudge.URL})
	if err != nil {
		t.Fatalf("Open paired: %v", err)
	}
	defer func() { _ = pairedApp.Close() }()

	mockResp = map[string]any{"ok": false, "verdict": "red", "reason": "AuditBundle hash mismatch (tampered)"}
	if _, err := pairedApp.AdoptProofCard(ctx, AdoptRequest{Source: rcptPath, Space: "work"}); !errors.Is(err, ErrAdoptInvalidProof) {
		t.Fatalf("SECURITY FAILURE: expected Judge-rejected .receipt.json to fail with ErrAdoptInvalidProof, got %v", err)
	}

	// 3. Attestation-only receipt MUST fail closed (no full §18 derivation replay).
	mockResp = map[string]any{"ok": true, "verdict": "amber", "attestationOnly": true}
	if _, err := pairedApp.AdoptProofCard(ctx, AdoptRequest{Source: rcptPath, Space: "work"}); !errors.Is(err, ErrAdoptInvalidProof) {
		t.Fatalf("SECURITY FAILURE: expected attestationOnly .receipt.json to fail with ErrAdoptInvalidProof, got %v", err)
	}

	// 4. Full green Judge verification MUST succeed and report Anchored=true when citationsMined > 0.
	mockResp = map[string]any{
		"ok":           true,
		"verdict":      "green",
		"verification": map[string]any{"citationsMined": 1},
	}
	res, err := pairedApp.AdoptProofCard(ctx, AdoptRequest{Source: rcptPath, Space: "work"})
	if err != nil || !res.OK || !res.Anchored || res.Kind != "receipt" {
		t.Fatalf("expected Judge-verified green .receipt.json to adopt cleanly, got res=%+v err=%v", res, err)
	}
}

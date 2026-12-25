package judgebridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

// VerifyBundleResult captures the response from nektar Rules' POST /v1/verify/bundle (§18).
type VerifyBundleResult struct {
	OK                  bool   `json:"ok"`
	Verdict             string `json:"verdict"`
	AdjudicationVerdict string `json:"adjudicationVerdict,omitempty"`
	Reason              string `json:"reason,omitempty"`
	AttestationOnly     bool   `json:"attestationOnly,omitempty"`
	PartiallyRedacted   bool   `json:"partiallyRedacted,omitempty"`
	IssuerPub           string `json:"issuerPub,omitempty"`
	BundleHash          string `json:"bundleHash,omitempty"`
	ReceiptHash         string `json:"receiptHash,omitempty"`
	Verification        *struct {
		CitationsMined     int `json:"citationsMined,omitempty"`
		CitationsBroadcast int `json:"citationsBroadcast,omitempty"`
		CitationsDraft     int `json:"citationsDraft,omitempty"`
	} `json:"verification,omitempty"`
}

// VerifyAuditBundle delegates standalone `.receipt.json` AuditBundle verification to the local
// nektar Rules (:18420) POST /v1/verify/bundle verifier so Merkle/SPV citations, Mangle derivations,
// non-revocation SMT proofs, and §18 OutputDAG commitments are enforced fail-closed.
func (c *Client) VerifyAuditBundle(
	ctx context.Context,
	rawBundleJSON []byte,
	offlineStructural bool,
	allowUnanchored bool,
) (*VerifyBundleResult, error) {
	if c == nil || !c.Configured() {
		return nil, errors.New("judgebridge: nektar Rules (:18420) verifier is not configured")
	}
	trimmed := bytes.TrimSpace(rawBundleJSON)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		return nil, errors.New("judgebridge: invalid AuditBundle JSON payload")
	}
	reqBody := map[string]any{
		"bundle":            json.RawMessage(trimmed),
		"offlineStructural": offlineStructural,
		"allowUnanchored":   allowUnanchored,
	}
	var out VerifyBundleResult
	if err := c.doJSON(ctx, http.MethodPost, "/v1/verify/bundle", reqBody, &out); err != nil {
		return nil, fmt.Errorf("judgebridge: POST /v1/verify/bundle failed (fail-closed): %w", err)
	}
	return &out, nil
}

// FreshnessCheckRequest queries nektar Rules' POST /v1/freshness/check for SPV/Overlay anchor freshness.
type FreshnessCheckRequest struct {
	Shard      string `json:"shard,omitempty"`
	ShardTag   string `json:"shardTag,omitempty"`
	OldBatchN  int64  `json:"oldBatchN"`
	OldLeafHex string `json:"oldLeafHex"`
	AnchorTxID string `json:"anchorTxid,omitempty"`
}

// FreshnessCheckResult captures the verdict returned by POST /v1/freshness/check.
type FreshnessCheckResult struct {
	Status  string `json:"status"`
	Summary string `json:"summary,omitempty"`
}

// CheckFreshness queries nektar Rules (:18420) POST /v1/freshness/check over the authenticated Judge client.
func (c *Client) CheckFreshness(ctx context.Context, req FreshnessCheckRequest) (*FreshnessCheckResult, error) {
	if c == nil || !c.Configured() {
		return nil, errors.New("judgebridge: nektar Rules (:18420) freshness verifier is not configured")
	}
	var out FreshnessCheckResult
	if err := c.doJSON(ctx, http.MethodPost, "/v1/freshness/check", req, &out); err != nil {
		return nil, fmt.Errorf("judgebridge: POST /v1/freshness/check failed: %w", err)
	}
	return &out, nil
}

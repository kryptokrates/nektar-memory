package judgebridge

import (
	"context"
	"net/http"
	"strings"
)

// RememberDraftSuggestion requests a schema-validated 1-click Confirm Rule Draft (never auto-activated).
type RememberDraftSuggestion struct {
	Space string `json:"space"`
	Prose string `json:"prose"`
	Actor string `json:"actor,omitempty"`
}

// SyncRememberBatchRequest coalesces nektar-memory's post-Remember Rules sync into 1 HTTP POST.
type SyncRememberBatchRequest struct {
	Facts           *SyncFactsRequest        `json:"facts,omitempty"`
	PolicyFacts     *SyncFactsRequest        `json:"policyFacts,omitempty"`
	VerifiedILang   *SyncVerifiedILangRequest `json:"verifiedILang,omitempty"`
	DraftSuggestion *RememberDraftSuggestion `json:"draftSuggestion,omitempty"`
}

// SyncRememberBatchResponse summarizes the 1-RTT coalesced Remember -> Rules sync.
type SyncRememberBatchResponse struct {
	OK                bool             `json:"ok"`
	BatchSync         bool             `json:"batchSync"`
	FactsResult       *SyncFactsResult `json:"factsResult,omitempty"`
	PolicyFactsResult *SyncFactsResult `json:"policyFactsResult,omitempty"`
	ILangResult       *SyncFactsResult `json:"ilangResult,omitempty"`
	DraftCreated      bool             `json:"draftCreated,omitempty"`
}

// SyncRememberBatch sends facts, optional governance-shard facts, and optional iLang / rule-draft
// work to `POST /v1/lawbook/sync-remember-batch` in one HTTP round-trip, falling back to sequential
// endpoints only if talking to an older server that returns HTTP 404.
func (c *Client) SyncRememberBatch(ctx context.Context, req SyncRememberBatchRequest) (*SyncRememberBatchResponse, error) {
	if c == nil || !c.Configured() {
		return nil, nil
	}
	var out SyncRememberBatchResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/lawbook/sync-remember-batch", req, &out)
	if err == nil && out.BatchSync {
		return &out, nil
	}
	if err != nil && !strings.Contains(err.Error(), "HTTP 404") && !strings.Contains(err.Error(), "HTTP 405") && !strings.Contains(err.Error(), "HTTP 501") {
		return nil, err
	}
	// Backwards-compatibility fallback for pre-batch Judge daemons.
	var fb SyncRememberBatchResponse
	fb.OK = true
	if req.Facts != nil && (len(req.Facts.Atoms) > 0 || len(req.Facts.Assertions) > 0) {
		res, fErr := c.SyncFacts(ctx, *req.Facts)
		if fErr != nil {
			return nil, fErr
		}
		fb.FactsResult = res
	}
	if req.PolicyFacts != nil && (len(req.PolicyFacts.Atoms) > 0 || len(req.PolicyFacts.Assertions) > 0) {
		res, pErr := c.SyncFacts(ctx, *req.PolicyFacts)
		if pErr != nil {
			return nil, pErr
		}
		fb.PolicyFactsResult = res
	}
	if req.VerifiedILang != nil && strings.TrimSpace(req.VerifiedILang.RawMarkdown) != "" {
		res, iErr := c.SyncVerifiedILang(ctx, *req.VerifiedILang)
		if iErr != nil {
			return nil, iErr
		}
		fb.ILangResult = res
	} else if req.DraftSuggestion != nil && strings.TrimSpace(req.DraftSuggestion.Prose) != "" {
		ok, _ := c.SuggestAndCreateRuleDraft(ctx, req.DraftSuggestion.Space, req.DraftSuggestion.Prose, req.DraftSuggestion.Actor)
		fb.DraftCreated = ok
	}
	return &fb, nil
}

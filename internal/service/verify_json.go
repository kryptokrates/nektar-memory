package service

import (
	"context"
	"os"
	"strings"

	"github.com/kryptokrates/nektar-core/receipt"

	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
)

func (a *App) resolveJudgeOrEnv() *judgebridge.Client {
	if a != nil && a.Judge != nil && a.Judge.Configured() {
		return a.Judge
	}
	envURL := strings.TrimSpace(os.Getenv("NEKTAR_JUDGE_URL"))
	if envURL != "" && !strings.EqualFold(envURL, "off") && !strings.EqualFold(envURL, "none") {
		return judgebridge.New(judgebridge.Config{
			BaseURL:     envURL,
			BearerToken: strings.TrimSpace(os.Getenv("NEKTAR_HTTP_TOKEN")),
		})
	}
	return nil
}

// VerifyJSONBytes verifies either a standalone `.receipt.json` AuditBundle (delegating fail-closed to
// nektar Rules' POST /v1/verify/bundle) or a standard MemoryPacket / JSON shard bundle offline.
func (a *App) VerifyJSONBytes(ctx context.Context, rawBytes []byte) (*VerifyResult, error) {
	if !detectReceiptOnlyJSON(rawBytes) {
		return a.VerifyArchiveBytes(ctx, rawBytes)
	}
	jc := a.resolveJudgeOrEnv()
	if jc == nil {
		return &VerifyResult{
			OK:        false,
			Kind:      "receipt",
			Verdict:   "red",
			Reason:    "standalone .receipt.json AuditBundle verification requires nektar Rules (:18420)",
			TruthNote: receipt.TruthNote,
		}, nil
	}
	vb, err := jc.VerifyAuditBundle(ctx, rawBytes, true, true)
	if err != nil {
		return &VerifyResult{ //nolint:nilerr // structured red VerifyResult
			OK:        false,
			Kind:      "receipt",
			Verdict:   "red",
			Reason:    err.Error(),
			TruthNote: receipt.TruthNote,
		}, nil
	}
	verdict := strings.TrimSpace(vb.Verdict)
	if verdict == "" && vb.OK {
		verdict = "green"
	} else if verdict == "" {
		verdict = "red"
	}
	return &VerifyResult{
		OK:        vb.OK,
		Kind:      "receipt",
		Verdict:   verdict,
		Reason:    vb.Reason,
		TruthNote: receipt.TruthNote,
	}, nil
}

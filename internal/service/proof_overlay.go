package service

import (
	"context"
	"errors"
	"strings"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/mdsync"
)

type (
	SectionProofOverlay = mdsync.SectionProofOverlay
	LockedStubOverlay   = mdsync.LockedStubOverlay
	ReceiptProofOverlay = mdsync.ReceiptProofOverlay
	NoteProofSummary    = mdsync.NoteProofSummary
	NoteProofOverlay    = mdsync.NoteProofOverlay
)

// ComputeNoteProofOverlay inspects live Markdown against committed Nektar Merkle fragments,
// BSV anchor status, encrypted `[!LOCKED]` stubs, and inline `nektarr1.*` receipt tokens.
func (a *App) ComputeNoteProofOverlay(ctx context.Context, space, relPath, content string) (*NoteProofOverlay, error) {
	if a == nil || a.Engine == nil || a.DB == nil {
		return nil, errors.New("proof-overlay: service unavailable")
	}
	listBranches := func(sp string) ([]string, error) {
		branches, err := a.ListSpaceBranches(sp)
		if err != nil {
			return nil, err
		}
		names := make([]string, 0, len(branches))
		for _, b := range branches {
			if strings.TrimSpace(b.Branch) != "" {
				names = append(names, b.Branch)
			}
		}
		return names, nil
	}
	verifyFn := func(vctx context.Context, tok string) *mdsync.VerifiedTokenInfo {
		vr, _ := a.VerifyToken(vctx, tok)
		if vr == nil {
			return nil
		}
		return &mdsync.VerifiedTokenInfo{
			OK:            vr.OK,
			Reason:        vr.Reason,
			ReceiptVerify: vr.ReceiptVerify,
		}
	}
	return mdsync.ComputeNoteProofOverlay(ctx, mdsync.ProofOverlayDeps{
		Engine:       a.Engine,
		DB:           a.DB,
		ListBranches: listBranches,
		VerifyToken:  verifyFn,
	}, space, relPath, content)
}

func remoteMapToReceiptVerification(tok string, remote map[string]any) *memengine.ReceiptVerification {
	return mdsync.RemoteMapToReceiptVerification(tok, remote)
}

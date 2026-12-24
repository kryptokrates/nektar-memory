package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/materialize"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

type SupersedeResult = memindex.SupersedeResult

func (a *App) recordRememberedEpistemicBasis(ctx context.Context, clientID string, in memengine.RememberInput, res *memengine.RememberResult) {
	if a == nil || a.Index == nil || res == nil || res.Seq <= 0 || in.Level >= memengine.LockedNoteLevel || in.Class == materialize.DocSpineClass || in.Class == "retraction" {
		return
	}
	a.Index.ClassifyAndRecordNoteBasis(ctx, memindex.EpistemicClassifyInput{Shard: res.Shard, Seq: res.Seq, RelPath: in.Path, Body: in.Text, ClientID: clientID, NoteClass: in.Class})
}

// Supersede commits an append-only replacement (or refutation when newText is empty) via AORG RefinementSupersedes.
func (a *App) Supersede(ctx context.Context, clientID, space string, oldSeq int64, newText, reason string) (*SupersedeResult, error) {
	if a == nil || a.Engine == nil || a.DB == nil || oldSeq <= 0 {
		return nil, errors.New("service: valid space and seq > 0 required")
	}
	sp := firstNonEmptyStr(space, memengine.PersonalSpace)
	if a.isAuthorityFragment(ctx, sp, oldSeq) {
		if _, untrusted := classifyUntrustedChannel(clientID, clientID); untrusted || !isTrustedHumanOrSystemWriter(clientID) {
			a.logDefenseEvent(ctx, sp, clientID, "authority_supersede_blocked", fmt.Sprintf("blocked non-owner supersede of %s#%d", sp, oldSeq), true)
			return nil, fmt.Errorf("%w: non-owner %q cannot supersede Pinned Rule fragment %s#%d", ErrBrainProvenanceRejected, clientID, sp, oldSeq)
		}
	}
	oldRec, err := a.DB.GetFragment(sp, oldSeq)
	if err != nil || oldRec.Seq == 0 {
		return nil, fmt.Errorf("service: target note %s#%d not found", sp, oldSeq)
	}
	why := firstNonEmptyStr(reason, "superseded outdated or unverified claim")
	body, disp, cls := strings.TrimSpace(newText), "superseded", oldRec.Class
	if body == "" {
		disp, cls, body = "refuted", "retraction", fmt.Sprintf("[REFUTED %s#%d: %s]", sp, oldSeq, why)
	}
	res, err := a.Remember(ctx, clientID, memengine.RememberInput{
		Shard: sp, Branch: "main", Level: oldRec.Level, Class: cls, Text: body,
		Refines: []core.RefinementEdge{{Kind: core.RefinementSupersedes, TargetShard: sp, TargetSeq: oldSeq, TargetHDP: oldRec.HDP, TargetLeaf: oldRec.Leaf, Reason: why}},
	})
	if err != nil {
		return nil, err
	}
	if a.Index != nil {
		_ = a.Index.DeleteFragment(ctx, sp, oldSeq)
		if disp == "refuted" {
			_ = a.Index.DeleteFragment(ctx, sp, res.Seq)
		}
	}
	return &SupersedeResult{OK: true, Space: sp, OldSeq: oldSeq, SupersededBySeq: res.Seq, Disposition: disp, CommitHash: res.CommitHash}, nil
}

// ConfirmNote marks an agent_unverified note as corroborated so it does not age out under TTL decay.
func (a *App) ConfirmNote(ctx context.Context, clientID, space string, seq int64) error {
	if a == nil || a.Index == nil || a.DB == nil || seq <= 0 {
		return errors.New("service: valid space and seq > 0 required")
	}
	sp, actor := firstNonEmptyStr(space, memengine.PersonalSpace), firstNonEmptyStr(clientID, "owner")
	if !isTrustedHumanOrSystemWriter(actor) {
		return fmt.Errorf("%w: only owner/human callers may confirm notes as owner_asserted (got %q)", ErrBrainProvenanceRejected, actor)
	}
	if a.Judge != nil && a.Judge.PolicyGateEnabled() {
		if _, err := a.Judge.CheckPolicyGate(ctx, "write", actor, sp, fmt.Sprintf("confirm:%d", seq)); err != nil {
			return err
		}
	}
	rec, err := a.DB.GetFragment(sp, seq)
	if err != nil || rec.Seq == 0 {
		return fmt.Errorf("service: target note %s#%d not found", sp, seq)
	}
	if _, err := a.Remember(ctx, actor, memengine.RememberInput{
		Shard: sp, Branch: "main", Level: memengine.DefaultPrivateNoteLevel, Class: "corroboration",
		Text:    fmt.Sprintf("Corroborated %s#%d by %s", sp, seq, actor),
		Refines: []core.RefinementEdge{{Kind: core.RefinementCorroborates, TargetShard: sp, TargetSeq: seq, TargetHDP: rec.HDP, TargetLeaf: rec.Leaf, Reason: "owner/agent corroboration"}},
	}); err != nil {
		return fmt.Errorf("service: commit corroboration fragment: %w", err)
	}
	return a.Index.ConfirmNote(ctx, sp, seq, actor)
}

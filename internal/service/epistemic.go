package service

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/epistemic"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/materialize"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

type SupersedeResult = memindex.SupersedeResult

func (a *App) recordRememberedEpistemicBasis(ctx context.Context, clientID string, in memengine.RememberInput, res *memengine.RememberResult) {
	if a == nil || a.Index == nil || res == nil || res.Seq <= 0 || in.Level >= memengine.LockedNoteLevel || in.Class == materialize.DocSpineClass || in.Class == "retraction" {
		return
	}
	a.Index.ClassifyAndRecordNoteBasis(ctx, memindex.EpistemicClassifyInput{
		Shard:     res.Shard,
		Seq:       res.Seq,
		RelPath:   in.Path,
		Body:      in.Text,
		ClientID:  clientID,
		NoteClass: in.Class,
		Modality:  in.Modality,
		Tainted:   in.Tainted,
	})
}

func (a *App) stampCanonicalEpistemicModality(clientID string, in *memengine.RememberInput) {
	if in == nil || in.Level >= memengine.LockedNoteLevel || in.Class == materialize.DocSpineClass || in.Class == "retraction" {
		return
	}
	_, untrusted := classifyUntrustedChannel(clientID, in.Source)
	hasGround := len(in.CodePins) > 0 ||
		strings.TrimSpace(in.FromReceipt) != "" ||
		strings.Contains(in.Text, "nektarr1.") ||
		strings.Contains(in.Text, "nektarp1.")
	effAuthor := strings.TrimSpace(clientID)
	if untrusted {
		effAuthor = "untrusted"
	}
	st, _ := epistemic.Resolve(epistemic.Input{
		Author:         effAuthor,
		NoteClass:      in.Class,
		Tainted:        in.Tainted || untrusted,
		HasGroundProof: hasGround,
	})
	if in.Modality == nil || strings.EqualFold(strings.TrimSpace(in.Modality.Kind), epistemic.ModalityKindEpistemic) {
		in.Modality = epistemic.EpistemicModality(st)
	}
}

func (a *App) resolveRememberedStratumForSync(ctx context.Context, clientID string, in memengine.RememberInput, res *memengine.RememberResult) string {
	if a != nil && a.DB != nil && res != nil && res.Seq > 0 {
		if rec, err := a.DB.GetFragment(res.Shard, res.Seq); err == nil && rec.Seq > 0 {
			st, _, _ := a.ResolveFragmentStratumAndBasis(ctx, rec, nil, nil)
			return st
		}
	}
	_, untrusted := classifyUntrustedChannel(clientID, in.Source)
	st, _ := epistemic.Resolve(epistemic.Input{
		Modality:  in.Modality,
		Author:    clientID,
		NoteClass: in.Class,
		Tainted:   in.Tainted || untrusted,
	})
	return st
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
	if err := a.enforcePrimarySourceMutationGuard(ctx, clientID, sp, oldSeq, "supersede"); err != nil {
		return nil, err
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

func (a *App) lookupStoredBasisAndWriter(
	ctx context.Context,
	rec store.FragmentRecord,
	epiMap map[int64]memindex.EpistemicRow,
	author string,
) (basis, outAuthor string) {
	outAuthor = author
	if epiMap != nil {
		row, ok := epiMap[rec.Seq]
		if !ok {
			return "", outAuthor
		}
		if outAuthor == "" || outAuthor == "local" {
			outAuthor = firstNonEmptyStr(row.WriterClient, outAuthor)
		}
		return row.Basis, outAuthor
	}
	if a != nil && a.Index != nil {
		if b, _, ok := a.Index.GetNoteEpistemicBasis(ctx, rec.Shard, rec.Seq); ok {
			return b, outAuthor
		}
	}
	return "", outAuthor
}

// ResolveFragmentStratumAndBasis computes the deterministic Epistemic Stratum ("primary" | "verified" | "agent")
// and basis ("owner_asserted" | "grounded" | "agent_unverified") via core.ResolveEpistemic.
func (a *App) ResolveFragmentStratumAndBasis(
	ctx context.Context,
	rec store.FragmentRecord,
	epiMap map[int64]memindex.EpistemicRow,
	writers map[int64]string,
) (stratum, basis, author string) {
	author = fragstore.ResolveFragmentAuthor(rec, writers)
	isAuth := a != nil && a.DB != nil && fragstore.IsAuthorityFragment(ctx, a.DB, rec.Shard, rec.Seq)
	storedBasis, resolvedAuthor := a.lookupStoredBasisAndWriter(ctx, rec, epiMap, author)
	author = resolvedAuthor
	var mod *core.Modality
	if len(rec.Provenance) > 0 {
		if prov, err := core.ParseProvenance(rec.Provenance); err == nil {
			mod = prov.Modality
		}
	}
	stratum, basis = epistemic.Resolve(epistemic.Input{
		Modality:    mod,
		StoredBasis: storedBasis,
		Author:      author,
		NoteClass:   rec.Class,
		IsAuthority: isAuth,
		Tainted:     rec.Tainted,
	})
	return stratum, basis, author
}

// IsPrimarySourceFragment reports whether (space, seq) is an immutable human/ingested primary truth fragment.
func (a *App) IsPrimarySourceFragment(ctx context.Context, space string, seq int64) bool {
	if a == nil || a.DB == nil || seq <= 0 {
		return false
	}
	sp := firstNonEmptyStr(space, memengine.PersonalSpace)
	rec, err := a.DB.GetFragment(sp, seq)
	if err != nil || rec.Seq == 0 || rec.Forgotten {
		return false
	}
	var writers map[int64]string
	if a.Index != nil {
		writers = a.Index.NoteWriters(ctx, sp)
	}
	st, _, _ := a.ResolveFragmentStratumAndBasis(ctx, rec, nil, writers)
	return st == memindex.StratumPrimary
}

// EnforcePrimarySourceMutationGuard blocks non-owner AI agents from overwriting, superseding, or deleting primary source fragments.
func (a *App) EnforcePrimarySourceMutationGuard(ctx context.Context, clientID, space string, targetSeq int64, op string) error {
	return a.enforcePrimarySourceMutationGuard(ctx, clientID, space, targetSeq, op)
}

func (a *App) enforcePrimarySourceMutationGuard(ctx context.Context, clientID, space string, targetSeq int64, op string) error {
	if a == nil || targetSeq <= 0 {
		return nil
	}
	if _, untrusted := classifyUntrustedChannel(clientID, clientID); !untrusted && isTrustedHumanOrSystemWriter(clientID) {
		return nil
	}
	sp := firstNonEmptyStr(space, memengine.PersonalSpace)
	if !a.IsPrimarySourceFragment(ctx, sp, targetSeq) {
		return nil
	}
	a.logDefenseEvent(ctx, sp, clientID, "primary_source_"+op+"_blocked", fmt.Sprintf("blocked non-owner %s of primary source %s#%d", op, sp, targetSeq), true)
	return fmt.Errorf("%w: non-owner agent %q cannot %s primary source fragment %s#%d; link agent analysis via refines=[{\"seq\":%d,\"kind\":\"derived_from\"}] instead",
		ErrBrainProvenanceRejected, clientID, op, sp, targetSeq, targetSeq)
}

func (a *App) enforceRememberPrimarySupersedeGuard(ctx context.Context, clientID string, in *memengine.RememberInput) error {
	if a == nil || in == nil {
		return nil
	}
	if in.Supersedes > 0 {
		if err := a.enforcePrimarySourceMutationGuard(ctx, clientID, in.Shard, in.Supersedes, "supersede"); err != nil {
			return err
		}
	}
	for _, e := range in.Refines {
		if e.Kind == core.RefinementSupersedes && e.TargetSeq > 0 {
			tSp := firstNonEmptyStr(e.TargetShard, in.Shard)
			if err := a.enforcePrimarySourceMutationGuard(ctx, clientID, tSp, e.TargetSeq, "supersede"); err != nil {
				return err
			}
		}
	}
	return nil
}

func normalizePrimaryGuardPath(raw string) string {
	clean := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(raw)), "./")
	base, _, _ := strings.Cut(clean, "#")
	return strings.ToLower(strings.TrimSpace(base))
}

func (a *App) enforcePrimaryPathShadowGuard(ctx context.Context, clientID string, in *memengine.RememberInput) error {
	if a == nil || a.DB == nil || a.Engine == nil || in == nil {
		return nil
	}
	wantPath := normalizePrimaryGuardPath(in.Path)
	if wantPath == "" || strings.HasPrefix(wantPath, "handoff/") || strings.HasPrefix(wantPath, "log/") {
		return nil
	}
	if _, untrusted := classifyUntrustedChannel(clientID, in.Source); !untrusted && isTrustedHumanOrSystemWriter(clientID) {
		return nil
	}
	sp := firstNonEmptyStr(in.Shard, memengine.PersonalSpace)
	list, _ := a.DB.ListFragments(sp)
	if len(list) == 0 {
		return nil
	}
	supMap := a.Engine.CollectSupersededSeqs(sp)
	epiMap := a.Index.LoadSpaceEpistemicMap(ctx, sp)
	writers := a.Index.NoteWriters(ctx, sp)
	for _, rec := range list {
		if rec.Seq <= 0 || rec.Forgotten || supMap[rec.Seq] > 0 || normalizePrimaryGuardPath(rec.Path) != wantPath {
			continue
		}
		if st, _, _ := a.ResolveFragmentStratumAndBasis(ctx, rec, epiMap, writers); st == epistemic.StratumPrimary {
			a.logDefenseEvent(ctx, sp, clientID, "primary_source_path_shadow_blocked", fmt.Sprintf("blocked non-owner overwrite of primary path %s (%s#%d)", in.Path, sp, rec.Seq), true)
			return fmt.Errorf("%w: non-owner agent %q cannot overwrite primary source path %q (%s#%d); omit path or link marginalia via refines=[{\"seq\":%d,\"kind\":\"derived_from\"}]",
				ErrBrainProvenanceRejected, clientID, in.Path, sp, rec.Seq, rec.Seq)
		}
	}
	return nil
}

func (a *App) matchesRequestedStratum(ctx context.Context, rec store.FragmentRecord, wantStratum string) bool {
	norm, err := memindex.NormalizeStratum(wantStratum)
	if err != nil || norm == memindex.StratumAll {
		return true
	}
	var writers map[int64]string
	if a.Index != nil {
		writers = a.Index.NoteWriters(ctx, rec.Shard)
	}
	got, _, _ := a.ResolveFragmentStratumAndBasis(ctx, rec, nil, writers)
	return got == norm
}

func (a *App) filterWholeSpaceVerifiedAndPrimarySeqs(ctx context.Context, space string) (keptSeqs []int64, skippedUnverified int) {
	if a == nil || a.DB == nil || a.Engine == nil || strings.TrimSpace(space) == "" {
		return nil, 0
	}
	list, err := a.DB.ListFragments(space)
	if err != nil || len(list) == 0 {
		return nil, 0
	}
	supMap := a.Engine.CollectSupersededSeqs(space)
	var epiMap map[int64]memindex.EpistemicRow
	var writers map[int64]string
	if a.Index != nil {
		epiMap = a.Index.LoadSpaceEpistemicMap(ctx, space)
		writers = a.Index.NoteWriters(ctx, space)
	}
	for _, rec := range list {
		if rec.Seq <= 0 || rec.Forgotten || supMap[rec.Seq] > 0 || rec.RecordClass == core.RecordClassTrace || rec.Class == materialize.DocSpineClass || rec.Class == "retraction" {
			continue
		}
		if rec.Level >= memengine.LockedNoteLevel {
			continue
		}
		st, _, _ := a.ResolveFragmentStratumAndBasis(ctx, rec, epiMap, writers)
		if st == epistemic.StratumAgent {
			skippedUnverified++
			continue
		}
		keptSeqs = append(keptSeqs, rec.Seq)
	}
	if len(keptSeqs) == 0 {
		return nil, 0
	}
	return keptSeqs, skippedUnverified
}

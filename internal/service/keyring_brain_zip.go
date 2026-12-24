package service

import (
	"context"
	"errors"
	"path"
	"strings"

	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/fraglaw"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

const ScopedBrainZipFormat = fraglaw.ScopedBrainZipFormat

var ErrLockedVaultKeyRingForbidden = fraglaw.ErrLockedVaultKeyRingForbidden

type (
	ScopedBrainKeyRingInput    = fraglaw.ScopedBrainKeyRingInput
	ScopedBrainZipNoteEntry    = fraglaw.ScopedBrainZipNoteEntry
	ScopedBrainZipManifest     = fraglaw.ScopedBrainZipManifest
	ScopedBrainZipVerifyReport = fraglaw.ScopedBrainZipVerifyReport
	ScopedBrainImportResult    = fraglaw.ScopedBrainImportResult
	ViewAsRequest              = fraglaw.ViewAsRequest
	FragmentViewRow            = fraglaw.FragmentViewRow
	ViewAsResult               = fraglaw.ViewAsResult
	PromoteActiveLawInput      = fraglaw.PromoteActiveLawInput
	PromoteActiveLawResult     = fraglaw.PromoteActiveLawResult
	FragmentLineageVertex      = fraglaw.FragmentLineageVertex
	FragmentLineageReport      = fraglaw.FragmentLineageReport
	RevokeKeyRingResult        = fraglaw.RevokeKeyRingResult
	RecallHitExplanation       = fraglaw.RecallHitExplanation
	SuppressedRecallSummary    = fraglaw.SuppressedRecallSummary
	RecallDetailedResult       = fraglaw.RecallDetailedResult
	RememberPreviewResult      = fraglaw.RememberPreviewResult
	DefenseDigest              = fraglaw.DefenseDigest
)

func (a *App) fragEnv() fraglaw.Env {
	if a == nil {
		return fraglaw.Env{}
	}
	return fraglaw.Env{
		DB:                       a.DB,
		Port:                     a.Port,
		Engine:                   a.Engine,
		Index:                    a.Index,
		Judge:                    a.Judge,
		OwnerPubHex:              a.OwnerProvenancePubHex,
		ClientAllowsSpace:        a.clientAllowsSpace,
		IsOwnerWriter:            isTrustedHumanOrSystemWriter,
		ClassifyUntrusted:        classifyUntrustedChannel,
		IsProtectedPath:          isProtectedIdentityOrRulePath,
		CheckUntrustedShield:     a.enforceUntrustedChannelShieldWithLog,
		CheckNormalizeBrainWrite: a.checkAndNormalizeBrainWrite,
		ErrProvenanceRejected:    ErrBrainProvenanceRejected,
	}
}

func (a *App) RotateSpaceEpoch(space string) (uint64, error) {
	if a == nil || a.Engine == nil || a.Engine.Lattice() == nil {
		return 0, errors.New("service: lattice manager unavailable")
	}
	sp := strings.TrimSpace(space)
	if sp == "" {
		sp = memengine.PersonalSpace
	}
	return a.Engine.Lattice().RotateEpoch(sp)
}

func (a *App) IssueScopedBrainKeyRing(ctx context.Context, in ScopedBrainKeyRingInput) (*lattice.KeyRing, error) {
	return fraglaw.IssueScopedBrainKeyRing(ctx, a.fragEnv(), in, true, in.Label)
}

func (a *App) ExportScopedBrainZip(ctx context.Context, space string, kr *lattice.KeyRing) ([]byte, *ScopedBrainZipManifest, error) {
	return fraglaw.ExportScopedBrainZip(ctx, a.fragEnv(), space, kr)
}

func VerifyScopedBrainZip(zipBytes []byte, expectedIssuerPubHex string) (*ScopedBrainZipVerifyReport, error) {
	return fraglaw.VerifyScopedBrainZip(zipBytes, expectedIssuerPubHex)
}

func (a *App) ImportScopedBrainZip(ctx context.Context, zipBytes []byte, targetSpace, expectedIssuerPubHex string) (*ScopedBrainImportResult, error) {
	rep, err := fraglaw.VerifyScopedBrainZip(zipBytes, expectedIssuerPubHex)
	if err != nil {
		return nil, err
	}
	files, err := fraglaw.ReadSafeBrainZipFiles(zipBytes)
	if err != nil {
		return nil, err
	}
	man := fraglaw.ParseManifestFromFiles(files)
	dst := strings.TrimSpace(targetSpace)
	if dst == "" {
		dst = man.Space
	}
	qDir := fraglaw.SafeImportQuarantineDir(man.Space)
	imported := 0
	for _, n := range man.Notes {
		lvl := n.WireTier
		if lvl < 0 || lvl >= memengine.LockedNoteLevel {
			lvl = memengine.DefaultPrivateNoteLevel
		}
		rel := qDir + "/" + path.Base(n.ZipPath)
		if _, rErr := a.Remember(ctx, "import:brain_pack", memengine.RememberInput{
			Shard: dst, Path: rel, Text: string(files[n.ZipPath]), Level: lvl, Source: "import:" + man.Space,
		}); rErr != nil {
			return nil, rErr
		}
		imported++
	}
	return &ScopedBrainImportResult{
		OK: true, TargetSpace: dst, SourceSpace: man.Space, ImportedNotes: imported, QuarantineDir: qDir, Verification: rep,
	}, nil
}

func (a *App) RecallDetailed(ctx context.Context, opts RecallOptions) (*RecallDetailedResult, error) {
	var sup *SuppressedRecallSummary
	var sigMap map[string][]memindex.HybridSignal
	if opts.Explain {
		sup = &SuppressedRecallSummary{}
		sigMap = make(map[string][]memindex.HybridSignal)
	}
	notes, err := a.recallWithTrace(ctx, opts, sup, sigMap)
	if err != nil {
		return nil, err
	}
	if !opts.Explain {
		return &RecallDetailedResult{Notes: notes}, nil
	}
	return fraglaw.AttachRecallExplanations(ctx, a.fragEnv(), notes, opts.CWD, sup, sigMap), nil
}

func checkFragmentDomainAndTime(rec store.FragmentRecord, opts RecallOptions, sup *SuppressedRecallSummary) bool {
	return fraglaw.CheckFragmentDomainAndTime(rec, opts.Domain, opts.SinceUnix, opts.UntilUnix, sup)
}

func (a *App) PreviewRemember(ctx context.Context, clientID string, in memengine.RememberInput) (*RememberPreviewResult, error) {
	return fraglaw.PreviewRemember(ctx, a.fragEnv(), clientID, in)
}

func (a *App) BuildDefenseDigest(ctx context.Context, space string, sinceHours int) (*DefenseDigest, error) {
	return fraglaw.BuildDefenseDigest(ctx, a.fragEnv(), space, sinceHours)
}

func (a *App) SetFragmentAuthority(ctx context.Context, callerClientID, space string, seq int64, pinned bool) (*fragstore.AuthorityFragmentRow, error) {
	return fraglaw.SetFragmentAuthority(ctx, a.fragEnv(), callerClientID, space, seq, pinned)
}

func (a *App) SimulateView(ctx context.Context, req ViewAsRequest) (*ViewAsResult, error) {
	return fraglaw.SimulateView(ctx, a.fragEnv(), req)
}

func (a *App) PromoteFragmentToActiveLaw(ctx context.Context, callerClientID string, in PromoteActiveLawInput) (*PromoteActiveLawResult, error) {
	return fraglaw.PromoteFragmentToActiveLaw(ctx, a.fragEnv(), callerClientID, in)
}

func (a *App) InspectFragmentLineage(ctx context.Context, space string, seq int64) (*FragmentLineageReport, error) {
	return fraglaw.InspectFragmentLineage(ctx, a.fragEnv(), space, seq)
}

func (a *App) RevokeScopedBrainKeyRing(ctx context.Context, callerClientID, space, clearanceRoot string, rotateEpoch bool) (*RevokeKeyRingResult, error) {
	return fraglaw.RevokeScopedBrainKeyRing(ctx, a.fragEnv(), callerClientID, space, clearanceRoot, rotateEpoch)
}

func (a *App) logDefenseEvent(ctx context.Context, space, channel, kind, detail string, blocked bool) {
	fraglaw.LogDefenseEvent(ctx, a.fragEnv(), fragstore.SecurityEventRow{
		Space: space, Channel: channel, Kind: kind, Detail: detail, Blocked: blocked,
	})
}

func (a *App) enforceAuthorityConflictsOnRemember(ctx context.Context, clientID string, in *memengine.RememberInput, dryRun bool) (int64, error) {
	return fraglaw.EnforceAuthorityConflicts(ctx, a.fragEnv(), clientID, in, dryRun)
}

func (a *App) isAuthorityFragment(ctx context.Context, shard string, seq int64) bool {
	if a == nil {
		return false
	}
	return fragstore.IsAuthorityFragment(ctx, a.DB, shard, seq)
}

func (a *App) authorityConflictSeq(ctx context.Context, shard string, seq int64) int64 {
	if a == nil {
		return 0
	}
	return fragstore.GetAuthorityConflictSeq(ctx, a.DB, shard, seq)
}

func (a *App) recordAuthorityConflict(ctx context.Context, shard string, seq, authSeq int64) {
	if a != nil {
		fragstore.RecordAuthorityConflict(ctx, a.DB, shard, seq, authSeq)
	}
}

package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"

	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/ilang"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/mdsync"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

// ErrDoorEscalatedPending indicates the Rules held the door unlock for attended operator approval.
var ErrDoorEscalatedPending = errors.New("doors: held in Rules (:18420) Attended ESCALATE queue awaiting operator approval")

// GovernedDoorUnlockRequest specifies Rules-gated Just-in-Time `bsecret://` door unlock.
type GovernedDoorUnlockRequest struct {
	Space              string   `json:"space"`
	Branch             string   `json:"branch,omitempty"`
	Vault              string   `json:"vault,omitempty"`
	DoorName           string   `json:"doorName"`
	CallerPubHex       string   `json:"callerPubHex,omitempty"`
	CallerChallengeTs  int64    `json:"callerChallengeTs,omitempty"`
	CallerChallengeSig string   `json:"callerChallengeSig,omitempty"`
	RequireCallerAuth  bool     `json:"-"` // true on external HTTP requests: non-empty pubkey + ECDSA challenge required
	RequestedScope     []string `json:"requestedScope,omitempty"`
	ApprovalTicket     string   `json:"approvalTicket,omitempty"`
	ClientID           string   `json:"clientId,omitempty"`
}

// GovernedDoorUnlockResult reports either RAM-decrypted secret delivery (on PROVEN) or escalation metadata (zero secret).
type GovernedDoorUnlockResult struct {
	Verdict        string                              `json:"verdict"`
	Door           *doors.DoorEntry                    `json:"door,omitempty"`
	Value          string                              `json:"value,omitempty"`
	ReceiptToken   string                              `json:"receiptToken,omitempty"`
	EscalationID   string                              `json:"escalationId,omitempty"`
	EscalationKind string                              `json:"escalationKind,omitempty"`
	ExpiresAt      int64                               `json:"expiresAt,omitempty"`
	Reason         string                              `json:"reason,omitempty"`
	Judge          *judgebridge.DoorAdjudicateResponse `json:"judge,omitempty"`
}

// UnlockDoorGoverned enforces mandatory Rules (:18420) Mangle + Just-in-Time `next:` + `scope:` +
// BRC-100 signed `::PROGRESS` + Top-Door Attended ESCALATE gating (zero local bypass!).
func (a *App) UnlockDoorGoverned(ctx context.Context, req GovernedDoorUnlockRequest) (*GovernedDoorUnlockResult, error) {
	if a == nil || a.Judge == nil || !a.Judge.Configured() {
		return nil, doors.ErrJudgeRequiredForDoorUnlock
	}
	space := strings.TrimSpace(req.Space)
	vault := strings.TrimSpace(req.Vault)
	if space == "" && vault != "" {
		space = vault
	}
	if space == "" {
		space = "brain"
	}
	if vault == "" {
		vault = space
	}
	branch := strings.TrimSpace(req.Branch)
	if branch == "" {
		branch = "main"
	}

	mgr := doors.NewManager(a.DB, a.Port, bstack.NewGroupRegistry())
	if req.RequireCallerAuth || strings.TrimSpace(req.CallerChallengeSig) != "" {
		if cErr := doors.VerifyDoorCallerChallenge(doors.DoorCallerChallenge{
			CallerPubHex: req.CallerPubHex,
			Space:        space,
			Vault:        vault,
			DoorName:     req.DoorName,
			TsUnix:       req.CallerChallengeTs,
			SigHex:       req.CallerChallengeSig,
			NowUnix:      time.Now().Unix(),
		}); cErr != nil {
			return nil, cErr
		}
	}
	de, hall, callerPub, err := mgr.VerifyMemberAndLookup(vault, req.DoorName, req.CallerPubHex)
	if err != nil {
		return nil, err
	}

	// Extract raw `::PROGRESS{...}` block line from committed `handoff/CURRENT.md` (zero booleans computed for Judge!).
	curMD, _, _ := a.loadSpaceContextForProvenance(ctx, space, branch, mdsync.BrainHandoffPath)
	rawProgress := ""
	for _, b := range ilang.ParseDocumentBlocks(curMD) {
		if b.Parsed.Kind == "PROGRESS" {
			rawProgress = b.Parsed.Raw
		}
	}

	jRes, jErr := a.Judge.AdjudicateDoorUnlock(ctx, judgebridge.DoorAdjudicateRequest{
		Space:             space,
		Vault:             hall.Vault,
		CallerPubHex:      callerPub,
		OwnerPubHex:       a.OwnerProvenancePubHex(ctx),
		DoorName:          de.Name,
		DoorTarget:        de.Door,
		DoorKind:          de.Kind,
		DoorScope:         de.Scope,
		GrantMode:         de.GrantMode,
		Top:               de.Top,
		RequestedScope:    req.RequestedScope,
		RawProgressBlock:  rawProgress,
		RevocationSMTRoot: hall.RevocationSMTRoot,
		ApprovalTicket:    strings.TrimSpace(req.ApprovalTicket),
	})
	if jRes != nil && strings.EqualFold(jRes.Verdict, "ESCALATED_PENDING_APPROVAL") {
		return &GovernedDoorUnlockResult{
			Verdict:        jRes.Verdict,
			Door:           de,
			EscalationID:   jRes.EscalationID,
			EscalationKind: jRes.EscalationKind,
			ExpiresAt:      jRes.ExpiresAt,
			Reason:         jRes.Reason,
			Judge:          jRes,
		}, ErrDoorEscalatedPending
	}
	if jErr != nil {
		return &GovernedDoorUnlockResult{
			Verdict: "DENIED",
			Door:    de,
			Reason:  jErr.Error(),
			Judge:   jRes,
		}, jErr
	}
	if jRes == nil || !strings.EqualFold(jRes.Verdict, "PROVEN") {
		reason := "Rules (:18420) did not return PROVEN"
		if jRes != nil && jRes.Reason != "" {
			reason = jRes.Reason
		}
		return &GovernedDoorUnlockResult{
			Verdict: "DENIED",
			Door:    de,
			Reason:  reason,
			Judge:   jRes,
		}, fmt.Errorf("doors: unlock rejected by Rules (:18420): %s", reason)
	}

	secretBytes, unlockedEntry, uErr := mgr.UnlockDoor(ctx, hall.Vault, de.Name, callerPub)
	if uErr != nil {
		return nil, uErr
	}
	secretStr := string(secretBytes)
	core.ZeroBytes(secretBytes)

	clientLabel := strings.TrimSpace(req.ClientID)
	if clientLabel == "" {
		clientLabel = "doors:" + callerPub[:12]
	}
	_ = a.Index.RecordAccess(ctx, memindex.AccessLogRecord{
		Client:  clientLabel,
		Op:      "unlock_door",
		Shard:   space,
		Tool:    "doors_unlock:" + de.Name,
		Receipt: jRes.ReceiptToken,
	})
	return &GovernedDoorUnlockResult{
		Verdict:      "PROVEN",
		Door:         unlockedEntry,
		Value:        secretStr,
		ReceiptToken: jRes.ReceiptToken,
		Judge:        jRes,
	}, nil
}

// IssueDoorOTP mints a single-use Owner-BRC-100-signed `nktotp1.*` OTP ticket for a Top Door.
func (a *App) IssueDoorOTP(ctx context.Context, space, vault, doorName string, ttl time.Duration) (string, int64, error) {
	mgr := doors.NewManager(a.DB, a.Port, bstack.NewGroupRegistry())
	var nonce [8]byte
	_, _ = rand.Read(nonce[:])
	if a.Judge != nil && a.Judge.Configured() {
		// Ensure Owner provenance key is pinned on the Rules before OTP verification.
		_, _ = a.AdvanceHandoffSeqFloor(ctx, space, a.GetHandoffSeqFloor(space))
	}
	return mgr.IssueOwnerOTPTicket(ctx, space, vault, doorName, ttl, hex.EncodeToString(nonce[:]))
}

// HarvestSpaceSecrets scans active non-locked fragments in `space` unconditionally by fragment
// Class/Level (never filtering by .md path prefixes), seals unencrypted secrets into
// `bsecret://<space>/<DOOR_NAME>`, and supersedes affected fragments with `{{DOOR_NAME}}` tokens.
func (a *App) HarvestSpaceSecrets(ctx context.Context, space, branch string, dryRun bool) (*doors.HarvestReport, error) {
	targetSpace := strings.TrimSpace(space)
	if targetSpace == "" {
		targetSpace = "brain"
	}
	if strings.TrimSpace(branch) == "" {
		branch = "main"
	}
	recalled, err := a.Engine.Recall(ctx, memengine.RecallInput{
		Shard:                targetSpace,
		Branch:               branch,
		Limit:                512,
		AllowUnanchoredDraft: true,
		Principal:            memengine.OwnerPrincipal(),
	})
	if err != nil {
		return nil, err
	}
	mgr := doors.NewManager(a.DB, a.Port, bstack.NewGroupRegistry())
	agg := &doors.HarvestReport{Vault: targetSpace, DryRun: dryRun}
	for _, r := range recalled {
		if r.Level >= memengine.LockedNoteLevel || r.Text == "" {
			continue
		}
		cls := strings.ToLower(strings.TrimSpace(r.Class))
		if cls == "evidence" || cls == "log" || cls == "retraction" {
			continue
		}
		label := fmt.Sprintf("%s#%d", targetSpace, r.Seq)
		updated, rep, hErr := doors.HarvestFragmentText(ctx, mgr, doors.FragmentHarvestInput{
			Vault:  targetSpace,
			Label:  label,
			Text:   r.Text,
			DryRun: dryRun,
		})
		if hErr != nil {
			return nil, hErr
		}
		agg.FilesScanned++
		if rep == nil || rep.FilesModified == 0 {
			continue
		}
		agg.FilesModified++
		agg.SecretsVaulted += rep.SecretsVaulted
		agg.Findings = append(agg.Findings, rep.Findings...)
		if !dryRun && updated != r.Text {
			if _, rErr := a.Remember(ctx, "owner", memengine.RememberInput{
				Shard:         targetSpace,
				Branch:        branch,
				Path:          r.Path,
				Class:         r.Class,
				Text:          updated,
				Refines:       []core.RefinementEdge{{TargetShard: targetSpace, TargetSeq: r.Seq, TargetHDP: r.HDP, TargetLeaf: r.Leaf, Kind: core.RefinementSupersedes}},
				CommitMessage: fmt.Sprintf("doors harvest: replace plaintext secret(s) in %s with {{DOOR}} tokens", label),
				Level:         r.Level,
			}); rErr != nil {
				return nil, rErr
			}
		}
	}
	return agg, nil
}

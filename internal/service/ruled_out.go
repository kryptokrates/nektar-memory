package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/fraglaw"
)

type (
	RuledOutInput      = fraglaw.RuledOutInput
	RuledOutCard       = fraglaw.RuledOutCard
	RuledOutCandidate  = fraglaw.RuledOutCandidate
	RuledOutSaveResult = fraglaw.RuledOutSaveResult
)

// SaveRuledOut commits a durable canonical `::EXCLUDE{...}` card and optionally promotes it into
// an enforced `nektar gate` Active Law rule (owner-only).
func (a *App) SaveRuledOut(ctx context.Context, clientID string, in RuledOutInput) (*RuledOutSaveResult, error) {
	if a == nil || a.Engine == nil {
		return nil, errors.New("service: engine unavailable")
	}
	actor := firstNonEmptyStr(clientID, "owner")
	_, untrusted := classifyUntrustedChannel(actor, actor)
	isOwner := !untrusted && isTrustedHumanOrSystemWriter(actor)
	if in.EnforceGate && !isOwner {
		return nil, fmt.Errorf("%w: only the human owner can enforce a Ruled Out card in nektar gate", ErrBrainProvenanceRejected)
	}
	_, block, err := fraglaw.BuildRuledOutBlock(in, isOwner)
	if err != nil {
		return nil, err
	}
	sp := firstNonEmptyStr(in.Space, memengine.PersonalSpace)
	if in.AllProjects {
		sp = memengine.PersonalSpace
	}
	if isOwner && a.Port != nil {
		today := time.Now().UTC().Format("2006-01-02")
		if signed, _, sErr := a.Port.SignProvenanceBlock(ctx, normSpaceKey(sp), block, map[string]string{
			"by": "owner_confirmed", "conf": "confirmed", "last": today,
		}); sErr == nil && signed != "" {
			block = signed
		}
	}
	rem, err := a.Remember(ctx, actor, memengine.RememberInput{
		Shard:         sp,
		Domain:        strings.TrimSpace(in.Domain),
		Branch:        "main",
		Class:         fraglaw.RuledOutClass,
		Public:        in.Public,
		Level:         memengine.ResolveUserNoteLevel(0, in.Public, "", false),
		Text:          block,
		CommitMessage: "ruled out: " + strings.TrimSpace(in.Rejected),
	})
	if err != nil {
		return nil, err
	}
	card, _ := fraglaw.ParseRuledOutBlock(block)
	card.Space, card.Seq, card.HDP, card.AllProjects = rem.Shard, rem.Seq, rem.HDP, strings.EqualFold(rem.Shard, memengine.PersonalSpace)
	out := &RuledOutSaveResult{OK: true, Card: card, CommitHash: rem.CommitHash}
	if in.EnforceGate {
		pat := firstNonEmptyStr(in.TargetPattern, in.Rejected)
		law, lErr := a.PromoteFragmentToActiveLaw(ctx, actor, PromoteActiveLawInput{
			Space:         rem.Shard,
			Seq:           rem.Seq,
			TemplateKind:  firstNonEmptyStr(in.TemplateKind, "auto"),
			TargetPattern: pat,
		})
		if lErr != nil {
			out.EnforceError = lErr.Error()
		} else {
			out.EnforcedLaw = law
			out.Card.EnforcedGate = true
		}
	}
	return out, nil
}

// ListRuledOut returns active durable `::EXCLUDE` cards for space (plus cross-project personal cards).
func (a *App) ListRuledOut(ctx context.Context, space, query, cwd string, limit int) ([]RuledOutCard, error) {
	return fraglaw.ListRuledOutCards(ctx, a.fragEnv(), fraglaw.RuledOutListOptions{
		Space: space, Query: query, CWD: cwd, IncludePersonal: true, Limit: limit,
	})
}

// ListRuledOutCandidates returns unpromoted session DiscardedAttempts for Needs You confirmation.
func (a *App) ListRuledOutCandidates(ctx context.Context, space string, limit int) ([]RuledOutCandidate, error) {
	return fraglaw.ListRuledOutCandidates(ctx, a.fragEnv(), space, limit)
}

// PromoteDeadEndInput configures 1-click promotion of a session DiscardedAttempt into a Ruled Out card.
type PromoteDeadEndInput struct {
	Space       string
	SessionID   string
	Reason      string
	UseInstead  string
	AllProjects bool
	EnforceGate bool
}

// PromoteSessionDeadEnd turns one session's DiscardedAttempt into a durable `::EXCLUDE` card.
func (a *App) PromoteSessionDeadEnd(ctx context.Context, clientID string, in PromoteDeadEndInput) (*RuledOutSaveResult, error) {
	if a == nil || a.Index == nil {
		return nil, errors.New("service: session index unavailable")
	}
	cap, err := a.Index.GetSessionCapsule(ctx, strings.TrimSpace(in.SessionID))
	if err != nil || cap == nil || len(cap.DiscardedAttempts) == 0 {
		return nil, fmt.Errorf("service: no discarded attempt found for session %q", in.SessionID)
	}
	rej := strings.TrimSpace(cap.DiscardedAttempts[len(cap.DiscardedAttempts)-1])
	why := firstNonEmptyStr(in.Reason, "failed in prior session "+in.SessionID)
	return a.SaveRuledOut(ctx, clientID, RuledOutInput{
		Space: firstNonEmptyStr(in.Space, cap.Space), AllProjects: in.AllProjects,
		Rejected: rej, Reason: why, UseInstead: in.UseInstead, EnforceGate: in.EnforceGate,
	})
}

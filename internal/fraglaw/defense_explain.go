package fraglaw

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/materialize"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

type RecallHitExplanation struct {
	Space                string                  `json:"space"`
	Seq                  int64                   `json:"seq"`
	HDP                  string                  `json:"hdp"`
	AccessZone           string                  `json:"accessZone"`
	Domain               string                  `json:"domain"`
	Epoch                uint64                  `json:"epoch"`
	MatchMode            string                  `json:"matchMode"`
	Signals              []memindex.HybridSignal `json:"signals,omitempty"`
	Freshness            memindex.NoteFreshness  `json:"freshness"`
	EpistemicBasis       string                  `json:"epistemicBasis,omitempty"`
	IsAuthority          bool                    `json:"isAuthority,omitempty"`
	AuthorityConflictSeq int64                   `json:"authorityConflictSeq,omitempty"`
	EnforcedGate         bool                    `json:"enforcedGate,omitempty"`
	NotBeforeHeight      int64                   `json:"notBeforeHeight,omitempty"`
}

type SuppressedRecallSummary struct {
	SpaceFiltered    int `json:"spaceFiltered,omitempty"`
	Paused           int `json:"paused,omitempty"`
	LockedWithheld   int `json:"lockedWithheld,omitempty"`
	Superseded       int `json:"superseded,omitempty"`
	TimeFiltered     int `json:"timeFiltered,omitempty"`
	DomainFiltered   int `json:"domainFiltered,omitempty"`
	Stale            int `json:"stale,omitempty"`
	UnverifiedAged   int `json:"unverifiedAged,omitempty"`
	AuthorityDemoted int `json:"authorityDemoted,omitempty"`
}

type RecallDetailedResult struct {
	Notes        []memengine.RecalledFragment    `json:"notes"`
	Explanations map[string]RecallHitExplanation `json:"explanations,omitempty"`
	Suppressed   *SuppressedRecallSummary        `json:"suppressed,omitempty"`
}

func CheckFragmentDomainAndTime(rec store.FragmentRecord, wantDomain string, sinceUnix, untilUnix int64, sup *SuppressedRecallSummary) bool {
	if (sinceUnix > 0 && rec.CreatedAt < sinceUnix) || (untilUnix > 0 && rec.CreatedAt > untilUnix) {
		if sup != nil {
			sup.TimeFiltered++
		}
		return false
	}
	wd := strings.TrimSpace(wantDomain)
	if wd != "" && !strings.EqualFold(ExtractFragmentDomain(rec), wd) {
		if sup != nil {
			sup.DomainFiltered++
		}
		return false
	}
	return true
}

func AttachRecallExplanations(
	ctx context.Context, env Env, notes []memengine.RecalledFragment,
	cwd string, sup *SuppressedRecallSummary, sigMap map[string][]memindex.HybridSignal,
) *RecallDetailedResult {
	out := &RecallDetailedResult{
		Notes:        notes,
		Suppressed:   sup,
		Explanations: make(map[string]RecallHitExplanation, len(notes)),
	}
	for _, n := range notes {
		if n.Seq <= 0 {
			continue
		}
		key := fmt.Sprintf("%s#%d", n.Shard, n.Seq)
		dom := lattice.DefaultDomain
		var nbHeight int64
		if env.DB != nil {
			if rec, gErr := env.DB.GetFragment(n.Shard, n.Seq); gErr == nil && rec.Seq > 0 {
				dom = ExtractFragmentDomain(rec)
				if prov, pErr := core.ParseProvenance(rec.Provenance); pErr == nil {
					nbHeight = int64(prov.NotBeforeHeight)
				}
			}
		}
		var fr memindex.NoteFreshness
		var basis string
		if env.Index != nil {
			fr = env.Index.EvaluateNoteFreshness(ctx, n.Shard, n.Seq, n.CreatedAt, cwd)
			basis, _, _ = env.Index.GetNoteEpistemicBasis(ctx, n.Shard, n.Seq)
		}
		ep := n.LatticeEpoch
		if ep == 0 {
			ep = 1
		}
		out.Explanations[key] = RecallHitExplanation{
			Space:                n.Shard,
			Seq:                  n.Seq,
			HDP:                  n.HDP,
			AccessZone:           AccessZoneName(n.Level),
			Domain:               dom,
			Epoch:                ep,
			MatchMode:            n.MatchMode,
			Signals:              sigMap[key],
			Freshness:            fr,
			EpistemicBasis:       basis,
			IsAuthority:          fragstore.IsAuthorityFragment(ctx, env.DB, n.Shard, n.Seq),
			AuthorityConflictSeq: fragstore.GetAuthorityConflictSeq(ctx, env.DB, n.Shard, n.Seq),
			EnforcedGate:         fragstore.HasActiveLawGate(ctx, env.DB, n.Shard, n.Seq),
			NotBeforeHeight:      nbHeight,
		}
	}
	return out
}

type RememberPreviewResult struct {
	OK                     bool     `json:"ok"`
	DryRun                 bool     `json:"dryRun"`
	Space                  string   `json:"space"`
	Domain                 string   `json:"domain"`
	AccessZone             string   `json:"accessZone"`
	PolicyVerdict          string   `json:"policyVerdict"`
	PolicyError            string   `json:"policyError,omitempty"`
	LockedSpansSiphoned    int      `json:"lockedSpansSiphoned"`
	SecretDoorPlaceholders []string `json:"secretDoorPlaceholders,omitempty"`
	CompiledFactAtoms      []string `json:"compiledFactAtoms,omitempty"`
	CompiledRuleCount      int      `json:"compiledRuleCount"`
	AuthorityConflictSeq   int64    `json:"authorityConflictSeq,omitempty"`
	SanitizedPreview       string   `json:"sanitizedPreview"`
}

type DefenseDigest struct {
	Space                 string                       `json:"space,omitempty"`
	SinceUnix             int64                        `json:"sinceUnix"`
	BlockedInjections     int                          `json:"blockedInjections"`
	BlockedSizeAnomalies  int                          `json:"blockedSizeAnomalies"`
	BlockedTamperAttempts int                          `json:"blockedTamperAttempts"`
	SiphonedLockBlocks    int                          `json:"siphonedLockBlocks"`
	HarvestedSecretDoors  int                          `json:"harvestedSecretDoors"`
	AuthorityConflicts    int                          `json:"authorityConflicts"`
	WebhookEnabled        bool                         `json:"webhookEnabled"`
	Events                []fragstore.SecurityEventRow `json:"events,omitempty"`
}

func LogDefenseEvent(ctx context.Context, env Env, ev fragstore.SecurityEventRow) {
	if env.DB == nil {
		return
	}
	if ev.TS <= 0 {
		ev.TS = time.Now().Unix()
	}
	ev.Space = firstNonEmpty(ev.Space, memengine.PersonalSpace)
	ev.Channel = firstNonEmpty(ev.Channel, "local")
	fragstore.RecordSecurityEvent(ctx, env.DB, ev)
	if ev.Blocked {
		dm := doors.NewManager(env.DB, env.Port, bstack.NewGroupRegistry())
		cfg := dm.GetDefenseWebhookConfig()
		if cfg.Enabled {
			baseCtx := context.WithoutCancel(ctx)
			go func() {
				wCtx, cancel := context.WithTimeout(baseCtx, 5*time.Second)
				defer cancel()
				_ = doors.DispatchDefenseWebhook(wCtx, cfg, ev)
			}()
		}
	}
}

func mayContainLockMarkup(s string) bool {
	low := strings.ToLower(s)
	return strings.Contains(low, "[!lock") || strings.Contains(low, "[!only") ||
		strings.Contains(low, "nektar:lock") || strings.Contains(low, "nektar:only") || strings.Contains(low, "[lock]")
}

func PreviewRemember(ctx context.Context, env Env, clientID string, in memengine.RememberInput) (*RememberPreviewResult, error) {
	if strings.TrimSpace(in.Shard) == "" {
		in.Shard = memengine.PersonalSpace
	}
	dom := firstNonEmpty(in.Domain, "default")
	in.Level = memengine.ResolveUserNoteLevel(in.Level, in.Public, in.BorgGroup, in.Level >= memengine.LockedNoteLevel)
	out := &RememberPreviewResult{
		OK: true, DryRun: true, Space: in.Shard, Domain: dom,
		AccessZone: AccessZoneName(in.Level), PolicyVerdict: "PROVEN",
	}
	cp := in
	if deniedReason := evaluatePreviewWriteGates(ctx, env, clientID, &cp, out); deniedReason != "" {
		out.OK, out.PolicyVerdict, out.PolicyError = false, "DENIED", deniedReason
		return out, nil
	}
	previewText := renderPreviewLockAndDoors(ctx, env, cp, dom, out)
	ex := judgebridge.ExtractFrontmatterFacts([]byte(previewText))
	out.CompiledFactAtoms = ex.Atoms
	out.CompiledRuleCount = len(ex.LawBookRulesL0) + len(ex.LawBookRulesTier) + len(ex.PolicyDAGRules)
	out.SanitizedPreview = previewText
	return out, nil
}

func evaluatePreviewWriteGates(ctx context.Context, env Env, clientID string, cp *memengine.RememberInput, out *RememberPreviewResult) string {
	if !env.ClientAllowsSpace(clientID, cp.Shard, false) {
		return "agent is not permitted to access Space"
	}
	if env.CheckUntrustedShield != nil {
		if err := env.CheckUntrustedShield(ctx, clientID, cp, false); err != nil {
			return err.Error()
		}
	}
	if env.CheckNormalizeBrainWrite != nil {
		if err := env.CheckNormalizeBrainWrite(ctx, cp); err != nil {
			return err.Error()
		}
	}
	confSeq, err := EnforceAuthorityConflicts(ctx, env, clientID, cp, true)
	if confSeq > 0 {
		out.AuthorityConflictSeq = confSeq
	}
	if err != nil {
		return err.Error()
	}
	if env.Judge != nil && env.Judge.PolicyGateEnabled() {
		actor := firstNonEmpty(clientID, "owner")
		if ch, untrusted := env.ClassifyUntrusted(clientID, cp.Source); untrusted {
			actor = ch
		}
		if _, err := env.Judge.CheckPolicyGate(ctx, "write", actor, cp.Shard, cp.Path); err != nil {
			return err.Error()
		}
	}
	return ""
}

func renderPreviewLockAndDoors(ctx context.Context, env Env, cp memengine.RememberInput, dom string, out *RememberPreviewResult) string {
	previewText := cp.Text
	if cp.Level < memengine.LockedNoteLevel && mayContainLockMarkup(previewText) {
		sh := materialize.ShatterDocument("memory/preview.md", "text/markdown", previewText)
		out.LockedSpansSiphoned = len(sh.Locks)
		if len(sh.Locks) > 0 {
			var b strings.Builder
			for _, sl := range sh.Slots {
				b.WriteString(materialize.BindLockTokens(sl.BodyTemplate, func(_ int) string { return "[SEALED IN LOCKED VAULT]" }))
				b.WriteString(sl.SeparatorAfter)
			}
			previewText = b.String()
		}
	}
	if cp.Level < memengine.LockedNoteLevel && env.DB != nil {
		dm := doors.NewManager(env.DB, env.Port, bstack.NewGroupRegistry())
		rw, rep, hErr := doors.HarvestFragmentText(ctx, dm, doors.FragmentHarvestInput{
			Vault:  cp.Shard,
			Domain: dom,
			Label:  "remember-preview",
			Text:   previewText,
			DryRun: true,
		})
		if hErr == nil && rep != nil {
			for _, f := range rep.Findings {
				out.SecretDoorPlaceholders = append(out.SecretDoorPlaceholders, f.Placeholder)
			}
			if rw != "" {
				previewText = rw
			}
		}
	}
	return previewText
}

func BuildDefenseDigest(ctx context.Context, env Env, space string, sinceHours int) (*DefenseDigest, error) {
	if sinceHours <= 0 {
		sinceHours = 24
	}
	sinceUnix := time.Now().Add(-time.Duration(sinceHours) * time.Hour).Unix()
	out := &DefenseDigest{Space: strings.TrimSpace(space), SinceUnix: sinceUnix}
	if env.DB != nil {
		dm := doors.NewManager(env.DB, env.Port, bstack.NewGroupRegistry())
		out.WebhookEnabled = dm.GetDefenseWebhookConfig().Enabled
		evs := fragstore.ListSecurityEvents(ctx, env.DB, space, sinceUnix, 200)
		out.Events = evs
		for _, ev := range evs {
			switch ev.Kind {
			case "prompt_injection", "base64_injection":
				out.BlockedInjections++
			case "size_anomaly":
				out.BlockedSizeAnomalies++
			case "protected_target_tamper", "locked_vault_tamper", "authority_contradiction", "authority_supersede_blocked":
				out.BlockedTamperAttempts++
			case "locked_siphon":
				out.SiphonedLockBlocks++
			case "secret_door_harvest":
				out.HarvestedSecretDoors++
			case "authority_prose_conflict":
				out.AuthorityConflicts++
			}
		}
	}
	return out, nil
}

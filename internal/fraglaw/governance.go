package fraglaw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/ilang"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/materialize"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

type ViewAsRequest struct {
	Space         string           `json:"space"`
	ViewerKind    string           `json:"viewerKind"` // owner | agent | untrusted | keyring
	ClientID      string           `json:"clientId,omitempty"`
	ClearanceRoot string           `json:"clearanceRoot,omitempty"`
	KeyRing       *lattice.KeyRing `json:"keyRing,omitempty"`
	Query         string           `json:"query,omitempty"`
	Domain        string           `json:"domain,omitempty"`
	Zone          string           `json:"zone,omitempty"`
	Limit         int              `json:"limit,omitempty"`
}

type FragmentViewRow struct {
	Space                string `json:"space"`
	Seq                  int64  `json:"seq"`
	HDP                  string `json:"hdp"`
	AccessZone           string `json:"accessZone"`
	Domain               string `json:"domain"`
	Epoch                uint64 `json:"epoch"`
	Class                string `json:"class,omitempty"`
	Path                 string `json:"path,omitempty"`
	CreatedAt            int64  `json:"createdAt"`
	AnchorTxID           string `json:"anchorTxid,omitempty"`
	Paused               bool   `json:"paused,omitempty"`
	Visible              bool   `json:"visible"`
	CanSupersede         bool   `json:"canSupersede"`
	SealReason           string `json:"sealReason,omitempty"`
	PreviewText          string `json:"previewText,omitempty"`
	IsAuthority          bool   `json:"isAuthority,omitempty"`
	AuthorityConflictSeq int64  `json:"authorityConflictSeq,omitempty"`
	EnforcedGate         bool   `json:"enforcedGate,omitempty"`
	FreshnessStatus      string `json:"freshnessStatus,omitempty"`
	EpistemicBasis       string `json:"epistemicBasis,omitempty"`
}

type ViewAsResult struct {
	Space          string            `json:"space"`
	CurrentEpoch   uint64            `json:"currentEpoch"`
	ActiveLawCount int               `json:"activeLawCount"`
	ViewerKind     string            `json:"viewerKind"`
	ViewerLabel    string            `json:"viewerLabel"`
	VisibleCount   int               `json:"visibleCount"`
	SealedCount    int               `json:"sealedCount"`
	Fragments      []FragmentViewRow `json:"fragments"`
}

func SetFragmentAuthority(ctx context.Context, env Env, callerClientID, space string, seq int64, pinned bool) (*fragstore.AuthorityFragmentRow, error) {
	if env.DB == nil {
		return nil, errors.New("service: store unavailable")
	}
	if _, untrusted := env.ClassifyUntrusted(callerClientID, callerClientID); untrusted || !env.IsOwnerWriter(callerClientID) {
		return nil, fmt.Errorf("%w: only the human owner can pin or unpin Pinned Rule fragments", env.ErrProvenanceRejected)
	}
	sp := firstNonEmpty(space, memengine.PersonalSpace)
	rec, err := env.DB.GetFragment(sp, seq)
	if err != nil || rec.Seq == 0 || rec.Forgotten {
		return nil, fmt.Errorf("service: fragment %s#%d not found", sp, seq)
	}
	if rec.Level >= memengine.LockedNoteLevel {
		return nil, errors.New("service: Locked Vault fragments cannot be pinned as shared Pinned Rules")
	}
	row := fragstore.AuthorityFragmentRow{Shard: sp, Seq: rec.Seq, HDP: rec.HDP, SignerPub: env.OwnerPubHex(ctx), PinnedUnix: time.Now().Unix()}
	if err := fragstore.SetAuthorityFragment(ctx, env.DB, row, pinned); err != nil {
		return nil, err
	}
	if env.Engine != nil {
		if _, _, aErr := env.Engine.CommitSystemAuditRecord(ctx, memengine.PoliciesShard, "authority-pin", map[string]any{"kind": "authority-pin", "pinned": pinned, "row": row}, false); aErr != nil {
			return nil, fmt.Errorf("service: commit authority-pin audit fragment: %w", aErr)
		}
	}
	if pinned && env.Judge != nil && env.Judge.Configured() {
		if _, sErr := env.Judge.SyncFacts(ctx, judgebridge.SyncFactsRequest{Shard: SanitizeJudgeShard(sp), Tier: 0, Atoms: []string{fmt.Sprintf("authority_fragment(%q, %d, %q)", sp, rec.Seq, rec.HDP)}}); sErr != nil {
			return nil, fmt.Errorf("service: sync authority fragment to Rules: %w", sErr)
		}
	}
	return &row, nil
}

func EnforceAuthorityConflicts(ctx context.Context, env Env, clientID string, in *memengine.RememberInput, dryRun bool) (int64, error) {
	if env.DB == nil || env.Engine == nil || in == nil || in.Level >= memengine.LockedNoteLevel {
		return 0, nil
	}
	sp := firstNonEmpty(in.Shard, memengine.PersonalSpace)
	authRows := fragstore.ListAuthorityFragments(ctx, env.DB, sp)
	if len(authRows) == 0 {
		return 0, nil
	}
	isOwner := env.IsOwnerWriter(clientID)
	if _, untrusted := env.ClassifyUntrusted(clientID, in.Source); untrusted {
		isOwner = false
	}
	if isOwner {
		return 0, nil
	}
	var softSeq int64
	for _, ar := range authRows {
		soft, err := checkSingleAuthorityFragment(ctx, env, clientID, in, ar, dryRun)
		if err != nil {
			return 0, err
		}
		if soft && softSeq == 0 {
			softSeq = ar.Seq
		}
	}
	return softSeq, nil
}

func loadActiveFragmentOptional(db *store.DB, sp string, seq int64) (store.FragmentRecord, bool) {
	rec, err := db.GetFragment(sp, seq)
	if err != nil || rec.Seq == 0 || rec.Forgotten {
		return store.FragmentRecord{}, false
	}
	return rec, true
}

func checkSingleAuthorityFragment(
	ctx context.Context, env Env, clientID string,
	in *memengine.RememberInput, ar fragstore.AuthorityFragmentRow, dryRun bool,
) (bool, error) {
	sp := firstNonEmpty(in.Shard, memengine.PersonalSpace)
	inNormPath := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(in.Path), "\\", "/"), "./")
	if in.Supersedes > 0 && in.Supersedes == ar.Seq {
		if !dryRun {
			LogDefenseEvent(ctx, env, fragstore.SecurityEventRow{
				Space: sp, Channel: clientID, Kind: "authority_supersede_blocked",
				Detail: fmt.Sprintf("blocked non-owner supersede of %s#%d", sp, ar.Seq), Blocked: true,
			})
		}
		return false, fmt.Errorf("%w: non-owner %q cannot supersede Pinned Rule fragment %s#%d", env.ErrProvenanceRejected, clientID, sp, ar.Seq)
	}
	rec, ok := loadActiveFragmentOptional(env.DB, sp, ar.Seq)
	if !ok {
		return false, nil
	}
	if inNormPath != "" && strings.EqualFold(strings.TrimPrefix(rec.Path, "./"), inNormPath) {
		if !dryRun {
			LogDefenseEvent(ctx, env, fragstore.SecurityEventRow{
				Space: sp, Channel: clientID, Kind: "authority_supersede_blocked",
				Detail: fmt.Sprintf("blocked non-owner overwrite of Authority path %s (%s#%d)", inNormPath, sp, ar.Seq), Blocked: true,
			})
		}
		return false, fmt.Errorf("%w: non-owner %q cannot overwrite Pinned Rule fragment %s#%d", env.ErrProvenanceRejected, clientID, sp, ar.Seq)
	}
	plain, ok := env.Engine.OpenFragmentPlaintext(ctx, rec, memengine.OpenPlaintextOpts{Principal: memengine.OwnerPrincipal()})
	if !ok || len(plain) == 0 {
		return false, nil
	}
	hardReason, soft := ilang.CheckFragmentAuthorityConflict(string(plain), in.Text)
	if hardReason != "" {
		if !dryRun {
			LogDefenseEvent(ctx, env, fragstore.SecurityEventRow{
				Space: sp, Channel: clientID, Kind: "authority_contradiction",
				Detail: fmt.Sprintf("%s#%d: %s", sp, ar.Seq, hardReason), Blocked: true,
			})
		}
		return false, fmt.Errorf("%w: contradicts Pinned Rule fragment %s#%d (%s)", env.ErrProvenanceRejected, sp, ar.Seq, hardReason)
	}
	return soft, nil
}

type simViewerCtx struct {
	space             string
	viewerKind        string
	clientID          string
	spPaused          bool
	agentAllowedSpace bool
	sess              *lattice.KeyRingSession
	krGrant           *lattice.ClearanceGrant
	krTiers           map[int]bool
	krDomSet          map[string]bool
	krSealOverride    string
}

func SimulateView(ctx context.Context, env Env, req ViewAsRequest) (*ViewAsResult, error) {
	if env.DB == nil || env.Engine == nil {
		return nil, errors.New("service: engine unavailable")
	}
	sp := firstNonEmpty(req.Space, memengine.PersonalSpace)
	vk := firstNonEmpty(strings.ToLower(strings.TrimSpace(req.ViewerKind)), "owner")
	limit := req.Limit
	if limit <= 0 || limit > 250 {
		limit = 120
	}
	curEpoch := currentSpaceEpochOrOne(env, sp)
	activeLaws := fragstore.ListActiveLawFragments(ctx, env.DB, sp)
	out := &ViewAsResult{
		Space: sp, CurrentEpoch: curEpoch, ActiveLawCount: len(activeLaws), ViewerKind: vk, ViewerLabel: vk,
	}
	sv, kr, err := buildSimViewerCtx(ctx, env, sp, vk, &req, out)
	if err != nil {
		return nil, err
	}
	if kr != nil && sv.krSealOverride == "" {
		sv.sess = lattice.NewKeyRingSession(kr, nil)
		defer sv.sess.Close()
	}
	recs, err := env.DB.ListFragments(sp)
	if err != nil {
		return nil, err
	}
	sup := env.Engine.CollectSupersededSeqs(sp)
	for i := len(recs) - 1; i >= 0 && len(out.Fragments) < limit; i-- {
		r := recs[i]
		if isSkippedSimulationRecord(r, sup) {
			continue
		}
		row := simulateSingleFragment(ctx, env, sv, r)
		if !matchesSimulationRowFilters(row, req) {
			continue
		}
		if row.Visible {
			out.VisibleCount++
		} else {
			out.SealedCount++
		}
		out.Fragments = append(out.Fragments, row)
	}
	return out, nil
}

func currentSpaceEpochOrOne(env Env, sp string) uint64 {
	if env.Engine.Lattice() != nil {
		if ep := env.Engine.Lattice().CurrentEpoch(sp); ep > 0 {
			return ep
		}
	}
	return 1
}

func isSkippedSimulationRecord(r store.FragmentRecord, sup map[int64]int64) bool {
	return r.Forgotten || r.Class == "retraction" || r.Class == materialize.DocSpineClass || sup[r.Seq] > 0 || r.RecordClass == "trace"
}

func matchesSimulationRowFilters(row FragmentViewRow, req ViewAsRequest) bool {
	if domFilter := strings.ToLower(strings.TrimSpace(req.Domain)); domFilter != "" && strings.ToLower(row.Domain) != domFilter {
		return false
	}
	if zoneFilter := strings.TrimSpace(req.Zone); zoneFilter != "" && !strings.EqualFold(strings.ReplaceAll(row.AccessZone, " ", "_"), strings.ReplaceAll(zoneFilter, " ", "_")) {
		return false
	}
	if qLow := strings.ToLower(strings.TrimSpace(req.Query)); qLow != "" && (!row.Visible || !strings.Contains(strings.ToLower(row.PreviewText), qLow)) {
		return false
	}
	return true
}

func buildSimViewerCtx(ctx context.Context, env Env, sp, vk string, req *ViewAsRequest, out *ViewAsResult) (simViewerCtx, *lattice.KeyRing, error) {
	sv := simViewerCtx{
		space:             sp,
		viewerKind:        vk,
		spPaused:          env.Index != nil && env.Index.GetSpaceState(ctx, sp) != memindex.SpaceActive,
		agentAllowedSpace: true,
	}
	var kr *lattice.KeyRing
	switch vk {
	case "keyring":
		var err error
		kr, sv.krSealOverride, err = resolveSimulationKeyRing(ctx, env, *req)
		if err != nil {
			return sv, nil, err
		}
		out.ViewerLabel = "Handoff Key"
		if kr != nil && sv.krSealOverride == "" {
			if g, tiers, vErr := ValidateBrainKeyRingGrant(kr, sp); vErr != nil {
				sv.krSealOverride = vErr.Error()
			} else {
				sv.krGrant, sv.krTiers = g, tiers
				sv.krDomSet = make(map[string]bool, len(g.Scope.AllowedDomains))
				for _, d := range g.Scope.AllowedDomains {
					sv.krDomSet[strings.ToLower(strings.TrimSpace(d))] = true
				}
			}
		}
	case "agent":
		req.ClientID = firstNonEmpty(req.ClientID, "claude")
		sv.clientID = req.ClientID
		sv.agentAllowedSpace = env.ClientAllowsSpace(req.ClientID, sp, true)
		out.ViewerLabel = "Agent: " + req.ClientID
	case "untrusted":
		out.ViewerLabel = "Untrusted Webpage / DM"
	default:
		out.ViewerLabel = "You (Owner)"
	}
	return sv, kr, nil
}

func resolveSimulationKeyRing(ctx context.Context, env Env, req ViewAsRequest) (*lattice.KeyRing, string, error) {
	if req.KeyRing != nil {
		if !isSimulationKeyRingSignatureValid(req.KeyRing) {
			return nil, "KeyRing expired or invalid signature", nil
		}
		return req.KeyRing, "", nil
	}
	cr := strings.ToLower(strings.TrimSpace(req.ClearanceRoot))
	if cr == "" || env.DB == nil {
		return nil, "", errors.New("service: clearanceRoot or keyRing required for keyring view simulation")
	}
	for _, m := range fragstore.ListIssuedKeyRings(ctx, env.DB, "") {
		if !strings.EqualFold(m.ClearanceRoot, cr) {
			continue
		}
		if m.RevokedUnix > 0 {
			return nil, "Revoked Handoff Key (ERR_CREDENTIAL_REVOKED)", nil
		}
		if m.ExpiresUnix > 0 && time.Now().Unix() > m.ExpiresUnix {
			return nil, "Expired Handoff Key", nil
		}
		var zones, doms []string
		_ = json.Unmarshal([]byte(m.AllowedZones), &zones)
		_ = json.Unmarshal([]byte(m.Domains), &doms)
		pubOnly := len(zones) == 1 && strings.EqualFold(zones[0], "Public")
		minted, err := IssueScopedBrainKeyRing(ctx, env, ScopedBrainKeyRingInput{
			Space: m.Space, PublicOnly: pubOnly, AllowedDomains: doms,
			MinEpoch: m.MinEpoch, MaxEpoch: m.MaxEpoch, ExpiresAt: m.ExpiresUnix,
		}, false, "")
		if err != nil {
			return nil, "", err
		}
		return minted, "", nil
	}
	return nil, "", fmt.Errorf("service: Handoff Key %q not found", cr)
}

func isSimulationKeyRingSignatureValid(kr *lattice.KeyRing) bool {
	return lattice.VerifyKeyRingSignatureAt(kr, "", time.Now().Unix()) == nil
}

func simulateSingleFragment(ctx context.Context, env Env, sv simViewerCtx, r store.FragmentRecord) FragmentViewRow {
	sp := sv.space
	ep := r.LatticeEpoch
	if ep == 0 {
		ep = 1
	}
	dom := ExtractFragmentDomain(r)
	isAuth := fragstore.IsAuthorityFragment(ctx, env.DB, sp, r.Seq)
	hasGate := fragstore.HasActiveLawGate(ctx, env.DB, sp, r.Seq)
	authConf := fragstore.GetAuthorityConflictSeq(ctx, env.DB, sp, r.Seq)
	notePaused := env.Index != nil && env.Index.IsNotePaused(ctx, sp, r.Seq)
	var frStatus, basis string
	if env.Index != nil && r.Level < memengine.LockedNoteLevel {
		frStatus = string(env.Index.EvaluateNoteFreshness(ctx, sp, r.Seq, r.CreatedAt, "").Status)
		basis, _, _ = env.Index.GetNoteEpistemicBasis(ctx, sp, r.Seq)
	}
	row := FragmentViewRow{
		Space: sp, Seq: r.Seq, HDP: r.HDP, AccessZone: AccessZoneName(r.Level),
		Domain: dom, Epoch: ep, Class: r.Class, Path: r.Path, CreatedAt: r.CreatedAt,
		AnchorTxID: r.AnchorTxID, Paused: notePaused, IsAuthority: isAuth,
		AuthorityConflictSeq: authConf, EnforcedGate: hasGate, FreshnessStatus: frStatus, EpistemicBasis: basis,
	}
	switch sv.viewerKind {
	case "owner":
		applyOwnerSimVisibility(ctx, env, r, &row)
	case "agent":
		applyAgentSimVisibility(ctx, env, sv, r, &row)
	case "untrusted":
		applyUntrustedSimVisibility(ctx, env, r, &row)
	case "keyring":
		applyKeyRingSimVisibility(sv, r, ep, dom, &row)
	}
	return row
}

func applyOwnerSimVisibility(ctx context.Context, env Env, r store.FragmentRecord, row *FragmentViewRow) {
	row.CanSupersede = true
	if r.Level >= memengine.LockedNoteLevel {
		row.SealReason = "Sealed in Locked Vault (Reveal in RAM only)"
		return
	}
	if plain, ok := env.Engine.OpenFragmentPlaintext(ctx, r, memengine.OpenPlaintextOpts{Principal: memengine.OwnerPrincipal()}); ok {
		row.Visible, row.PreviewText = true, sanitizeLockTokensForViewer(string(plain))
	} else {
		row.SealReason = "Sealed under foreign wallet key"
	}
}

func applyAgentSimVisibility(ctx context.Context, env Env, sv simViewerCtx, r store.FragmentRecord, row *FragmentViewRow) {
	row.CanSupersede = !row.IsAuthority && !row.EnforcedGate && !env.IsProtectedPath(r.Path)
	switch {
	case !sv.agentAllowedSpace:
		row.SealReason = fmt.Sprintf("Hidden: Space %q not granted to %s", sv.space, sv.clientID)
	case sv.spPaused:
		row.SealReason = "Hidden: Space is PAUSED for AI agents"
	case row.Paused:
		row.SealReason = "Hidden: Fragment is PAUSED for AI agents"
	case r.Level >= memengine.LockedNoteLevel:
		row.SealReason = "Hidden: Locked Vault isolated from AI agents"
	default:
		p := guard.Principal{Type: "Agent", ID: "dock:" + sv.clientID, Level: memengine.DefaultPrivateNoteLevel}
		if plain, ok := env.Engine.OpenFragmentPlaintext(ctx, r, memengine.OpenPlaintextOpts{Principal: p}); ok {
			row.Visible, row.PreviewText = true, sanitizeLockTokensForViewer(string(plain))
		} else {
			row.SealReason = "Sealed above agent clearance"
		}
	}
}

func applyUntrustedSimVisibility(ctx context.Context, env Env, r store.FragmentRecord, row *FragmentViewRow) {
	if r.Level > 0 {
		row.SealReason = fmt.Sprintf("Hidden from untrusted channel (%s)", row.AccessZone)
		return
	}
	if plain, ok := env.Engine.OpenFragmentPlaintext(ctx, r, memengine.OpenPlaintextOpts{Principal: guard.Principal{Type: "External", ID: "web", Level: 0}}); ok {
		row.Visible, row.PreviewText = true, sanitizeLockTokensForViewer(string(plain))
	} else {
		row.SealReason = "Sealed"
	}
}

func applyKeyRingSimVisibility(sv simViewerCtx, r store.FragmentRecord, ep uint64, dom string, row *FragmentViewRow) {
	if sv.krSealOverride != "" {
		row.SealReason = sv.krSealOverride
		return
	}
	if sv.sess != nil {
		if plain, ok := OpenFragmentWithKeyRing(r, sv.sess, sv.krTiers); ok {
			row.Visible, row.PreviewText = true, sanitizeLockTokensForViewer(string(plain))
			return
		}
	}
	switch {
	case r.Level >= memengine.LockedNoteLevel:
		row.SealReason = "Mathematically excluded: Locked Vault"
	case !sv.krTiers[r.Level]:
		row.SealReason = fmt.Sprintf("Mathematically sealed: Zone %q not in KeyRing", row.AccessZone)
	case sv.krGrant != nil && (ep < sv.krGrant.Scope.MinEpoch || ep > sv.krGrant.Scope.MaxEpoch):
		row.SealReason = fmt.Sprintf("Mathematically sealed: Epoch %d outside KeyRing [%d..%d]", ep, sv.krGrant.Scope.MinEpoch, sv.krGrant.Scope.MaxEpoch)
	case len(sv.krDomSet) > 0 && !sv.krDomSet[strings.ToLower(dom)]:
		row.SealReason = fmt.Sprintf("Mathematically sealed: Domain %q not in KeyRing", dom)
	default:
		row.SealReason = "Mathematically sealed: GGM key absent"
	}
}

func sanitizeLockTokensForViewer(text string) string {
	if !strings.Contains(text, "{{NEKTAR_LOCK:") {
		return text
	}
	out := text
	for {
		start := strings.Index(out, "{{NEKTAR_LOCK:")
		if start < 0 {
			break
		}
		end := strings.Index(out[start:], "}}")
		if end < 0 {
			break
		}
		out = out[:start] + "[🔒 SEALED LOCKED VAULT SPAN]" + out[start+end+2:]
	}
	return out
}

type PromoteActiveLawInput struct {
	Space         string `json:"space"`
	Seq           int64  `json:"seq"`
	TargetSpace   string `json:"targetSpace,omitempty"`
	TemplateKind  string `json:"templateKind,omitempty"`
	TargetPattern string `json:"targetPattern,omitempty"`
}

type PromoteActiveLawResult struct {
	OK            bool                     `json:"ok"`
	Space         string                   `json:"space"`
	Seq           int64                    `json:"seq"`
	HDP           string                   `json:"hdp"`
	ArmedShards   []string                 `json:"armedShards"`
	TemplateKind  string                   `json:"templateKind"`
	TargetPattern string                   `json:"targetPattern"`
	Rules         []string                 `json:"rules"`
	ActiveGates   []fragstore.ActiveLawRow `json:"activeGates"`
}

func PromoteFragmentToActiveLaw(ctx context.Context, env Env, callerClientID string, in PromoteActiveLawInput) (*PromoteActiveLawResult, error) {
	if env.DB == nil || env.Engine == nil {
		return nil, errors.New("service: engine unavailable")
	}
	if _, untrusted := env.ClassifyUntrusted(callerClientID, callerClientID); untrusted || !env.IsOwnerWriter(callerClientID) {
		return nil, fmt.Errorf("%w: only the human owner can promote fragments to Rules", env.ErrProvenanceRejected)
	}
	sp := firstNonEmpty(in.Space, memengine.PersonalSpace)
	rec, err := env.DB.GetFragment(sp, in.Seq)
	if err != nil || rec.Seq == 0 || rec.Forgotten {
		return nil, fmt.Errorf("service: fragment %s#%d not found", sp, in.Seq)
	}
	if rec.Level >= memengine.LockedNoteLevel {
		return nil, errors.New("service: Locked Vault fragments cannot be promoted to Public Rules")
	}
	plain, ok := env.Engine.OpenFragmentPlaintext(ctx, rec, memengine.OpenPlaintextOpts{Principal: memengine.OwnerPrincipal()})
	if !ok {
		return nil, fmt.Errorf("service: unable to open fragment %s#%d", sp, in.Seq)
	}
	plan, err := judgebridge.CompileActiveLawClauses(sp, rec.Seq, rec.HDP, in.TemplateKind, in.TargetPattern, string(plain))
	if err != nil {
		return nil, err
	}
	targetShard := SanitizeJudgeShard(firstNonEmpty(in.TargetSpace, sp))
	shards := []string{"safety"}
	if targetShard != "safety" {
		shards = append(shards, targetShard)
	}
	if env.Judge != nil && env.Judge.Configured() {
		if err := env.Judge.CommitActiveLawRules(ctx, shards, plan); err != nil {
			return nil, err
		}
	}
	now := time.Now().Unix()
	var saved []fragstore.ActiveLawRow
	for i, rText := range plan.Rules {
		row := fragstore.ActiveLawRow{Shard: sp, Seq: rec.Seq, HDP: rec.HDP, RuleHash: plan.RuleHashes[i], RuleText: rText, TemplateKind: plan.TemplateKind, TargetPattern: plan.TargetPattern, ArmedUnix: now}
		if err := fragstore.SaveActiveLawFragment(ctx, env.DB, row); err != nil {
			return nil, fmt.Errorf("service: save active law fragment: %w", err)
		}
		if env.Engine != nil {
			if _, _, aErr := env.Engine.CommitSystemAuditRecord(ctx, memengine.PoliciesShard, "active-law-bind", map[string]any{"kind": "active-law-bind", "row": row}, false); aErr != nil {
				return nil, fmt.Errorf("service: commit active-law-bind audit fragment: %w", aErr)
			}
		}
		saved = append(saved, row)
	}
	return &PromoteActiveLawResult{OK: true, Space: sp, Seq: rec.Seq, HDP: rec.HDP, ArmedShards: shards, TemplateKind: plan.TemplateKind, TargetPattern: plan.TargetPattern, Rules: plan.Rules, ActiveGates: saved}, nil
}

type FragmentLineageVertex struct {
	Space      string `json:"space"`
	Seq        int64  `json:"seq"`
	HDP        string `json:"hdp"`
	Leaf       string `json:"leaf"`
	Relation   string `json:"relation"`
	Reason     string `json:"reason,omitempty"`
	AccessZone string `json:"accessZone"`
	Domain     string `json:"domain"`
	Epoch      uint64 `json:"epoch"`
	CreatedAt  int64  `json:"createdAt"`
	AnchorTxID string `json:"anchorTxid,omitempty"`
}

type FragmentLineageReport struct {
	Space                string                   `json:"space"`
	Seq                  int64                    `json:"seq"`
	HDP                  string                   `json:"hdp"`
	Leaf                 string                   `json:"leaf"`
	CommitHash           string                   `json:"commitHash,omitempty"`
	AccessZone           string                   `json:"accessZone"`
	Domain               string                   `json:"domain"`
	Epoch                uint64                   `json:"epoch"`
	EpistemicBasis       string                   `json:"epistemicBasis"`
	DecayRemainingSec    int64                    `json:"decayRemainingSec,omitempty"`
	IsAuthority          bool                     `json:"isAuthority"`
	AuthorityConflictSeq int64                    `json:"authorityConflictSeq,omitempty"`
	Freshness            memindex.NoteFreshness    `json:"freshness"`
	ActiveLawGates       []fragstore.ActiveLawRow  `json:"activeLawGates,omitempty"`
	Root                 *FragmentExploreNode      `json:"root,omitempty"`
	Ancestors            []FragmentExploreNode     `json:"ancestors,omitempty"`
	Descendants          []FragmentExploreNode     `json:"descendants,omitempty"`
	Edges                []FragmentExploreEdge     `json:"edges,omitempty"`
	Receipts             []FragmentExploreReceipt  `json:"receipts,omitempty"`
	Backlinks            []FragmentExploreBacklink `json:"backlinks,omitempty"`
	Vertices             []FragmentLineageVertex   `json:"vertices"`
}

func InspectFragmentLineage(ctx context.Context, env Env, space string, seq int64) (*FragmentLineageReport, error) {
	if env.DB == nil {
		return nil, errors.New("service: store unavailable")
	}
	sp := firstNonEmpty(space, memengine.PersonalSpace)
	rec, err := env.DB.GetFragment(sp, seq)
	if err != nil || rec.Seq == 0 {
		return nil, fmt.Errorf("service: fragment %s#%d not found", sp, seq)
	}
	ep := rec.LatticeEpoch
	if ep == 0 {
		ep = 1
	}
	var basis string
	var corr int64
	var fr memindex.NoteFreshness
	if env.Index != nil {
		basis, corr, _ = env.Index.GetNoteEpistemicBasis(ctx, sp, seq)
		fr = env.Index.EvaluateNoteFreshness(ctx, sp, seq, rec.CreatedAt, "")
	}
	if basis == "" {
		basis = memindex.EpistemicOwnerAsserted
	}
	var decayRem int64
	if basis == memindex.EpistemicAgentUnverified && corr == 0 && rec.CreatedAt > 0 {
		exp := rec.CreatedAt + int64(memindex.DefaultUnverifiedAgentNoteTTL.Seconds())
		if rem := exp - time.Now().Unix(); rem > 0 {
			decayRem = rem
		}
	}
	var gates []fragstore.ActiveLawRow
	for _, g := range fragstore.ListActiveLawFragments(ctx, env.DB, sp) {
		if g.Seq == seq {
			gates = append(gates, g)
		}
	}
	rep := &FragmentLineageReport{
		Space: sp, Seq: rec.Seq, HDP: rec.HDP, Leaf: rec.Leaf, CommitHash: rec.CommitHash,
		AccessZone: AccessZoneName(rec.Level), Domain: ExtractFragmentDomain(rec), Epoch: ep,
		EpistemicBasis: basis, DecayRemainingSec: decayRem,
		IsAuthority:          fragstore.IsAuthorityFragment(ctx, env.DB, sp, seq),
		AuthorityConflictSeq: fragstore.GetAuthorityConflictSeq(ctx, env.DB, sp, seq),
		Freshness:            fr, ActiveLawGates: gates,
	}
	addVertex := func(targetShard string, targetSeq int64, rel, reason string) {
		r, gErr := env.DB.GetFragment(targetShard, targetSeq)
		if gErr != nil || r.Seq == 0 {
			return
		}
		vEp := r.LatticeEpoch
		if vEp == 0 {
			vEp = 1
		}
		rep.Vertices = append(rep.Vertices, FragmentLineageVertex{
			Space: r.Shard, Seq: r.Seq, HDP: r.HDP, Leaf: r.Leaf, Relation: rel, Reason: reason,
			AccessZone: AccessZoneName(r.Level), Domain: ExtractFragmentDomain(r), Epoch: vEp,
			CreatedAt: r.CreatedAt, AnchorTxID: r.AnchorTxID,
		})
	}
	walkLineageAncestors(env, sp, seq, addVertex)
	addVertex(sp, seq, "self", "")
	if supBy, sErr := env.DB.SupersededBy(sp, seq); sErr == nil && supBy > 0 {
		addVertex(sp, supBy, "superseded_by", "")
	}
	populateFragmentExplorer(ctx, env, rep)
	return rep, nil
}

func walkLineageAncestors(env Env, sp string, seq int64, addVertex func(string, int64, string, string)) {
	curShard, curSeq := sp, seq
	seen := map[string]bool{fmt.Sprintf("%s#%d", sp, seq): true}
	for range 8 {
		cRec, cErr := env.DB.GetFragment(curShard, curSeq)
		if cErr != nil || cRec.Seq == 0 {
			break
		}
		nextShard, nextSeq, rel, reason := collectRefinementEdges(cRec, curShard, seen, addVertex)
		if nextSeq <= 0 {
			break
		}
		nKey := fmt.Sprintf("%s#%d", nextShard, nextSeq)
		if !seen[nKey] {
			seen[nKey] = true
			addVertex(nextShard, nextSeq, firstNonEmpty(rel, "ancestor"), reason)
		}
		curShard, curSeq = nextShard, nextSeq
	}
}

func collectRefinementEdges(
	cRec store.FragmentRecord, curShard string, seen map[string]bool,
	addVertex func(string, int64, string, string),
) (nextShard string, nextSeq int64, rel, reason string) {
	if cRec.Supersedes > 0 {
		nextShard, nextSeq, rel = curShard, cRec.Supersedes, "ancestor"
	}
	prov, pErr := core.ParseProvenance(cRec.Provenance)
	if pErr != nil {
		return nextShard, nextSeq, rel, reason
	}
	for _, edge := range prov.Refines {
		es := firstNonEmpty(edge.TargetShard, curShard)
		key := fmt.Sprintf("%s#%d", es, edge.TargetSeq)
		if edge.TargetSeq <= 0 || seen[key] {
			continue
		}
		seen[key] = true
		addVertex(es, edge.TargetSeq, firstNonEmpty(string(edge.Kind), "ancestor"), edge.Reason)
		if nextSeq == 0 {
			nextShard, nextSeq, reason = es, edge.TargetSeq, edge.Reason
		}
	}
	return nextShard, nextSeq, rel, reason
}

type RevokeKeyRingResult struct {
	OK                bool   `json:"ok"`
	Space             string `json:"space"`
	ClearanceRoot     string `json:"clearanceRoot"`
	NewBrainEpoch     uint64 `json:"newBrainEpoch,omitempty"`
	NewLawBookEpoch   uint64 `json:"newLawBookEpoch,omitempty"`
	RevocationSMTRoot string `json:"revocationSmtRoot,omitempty"`
	OfflineZipNotice  string `json:"offlineZipNotice"`
}

func RevokeScopedBrainKeyRing(ctx context.Context, env Env, callerClientID, space, clearanceRoot string, rotateEpoch bool) (*RevokeKeyRingResult, error) {
	if env.DB == nil {
		return nil, errors.New("service: store unavailable")
	}
	if _, untrusted := env.ClassifyUntrusted(callerClientID, callerClientID); untrusted || !env.IsOwnerWriter(callerClientID) {
		return nil, fmt.Errorf("%w: only the human owner can revoke Handoff Keys", env.ErrProvenanceRejected)
	}
	cr := strings.ToLower(strings.TrimSpace(clearanceRoot))
	if cr == "" {
		return nil, errors.New("service: clearanceRoot is required")
	}
	meta, found := fragstore.MarkKeyRingRevoked(ctx, env.DB, cr, time.Now().Unix())
	sp := firstNonEmpty(space, meta.Space, memengine.PersonalSpace)
	if !found && strings.TrimSpace(space) == "" {
		return nil, fmt.Errorf("service: Handoff Key %q not found", cr)
	}
	out := &RevokeKeyRingResult{
		OK:               true,
		Space:            sp,
		ClearanceRoot:    cr,
		OfflineZipNotice: "Live queries and child delegations are blocked immediately; future fragments encrypt under the new epoch. Any .zip snapshot already downloaded offline retains read access to historical epochs Min..Max.",
	}
	if rotateEpoch && env.Engine != nil && env.Engine.Lattice() != nil {
		if ep, rErr := env.Engine.Lattice().RotateEpoch(sp); rErr == nil {
			out.NewBrainEpoch = ep
		}
	}
	if env.Engine != nil {
		if _, _, rErr := env.Engine.CommitSystemAuditRecord(ctx, memengine.RevocationsShard, "keyring-revoked", map[string]any{"kind": "keyring-revoked", "space": sp, "clearanceRoot": cr, "revokedUnix": time.Now().Unix()}, false); rErr != nil {
			return nil, fmt.Errorf("service: commit keyring revocation fragment: %w", rErr)
		}
	}
	if env.Judge != nil && env.Judge.Configured() {
		jEp, smtRoot, _ := env.Judge.RevokeClearanceAndRotate(ctx, SanitizeJudgeShard(sp), cr)
		out.NewLawBookEpoch = jEp
		out.RevocationSMTRoot = smtRoot
	}
	return out, nil
}

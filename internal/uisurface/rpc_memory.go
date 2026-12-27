package uisurface

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-core/sysutil"
	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/fraglaw"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

var reInlineLockRef = regexp.MustCompile(`\{\{NEKTAR_LOCK:[^}]+\}\}`)

// RPCRequest is the single parameterless JSON-RPC style envelope for POST /v1/rpc and MCP UI actions.
// Zero identifiers, filters, or tokens ever travel in URL paths or query strings.
type RPCRequest struct {
	Op      string   `json:"op"`
	Spaces  []string `json:"spaces,omitempty"`
	Space   string   `json:"space,omitempty"`
	Seq     int64    `json:"seq,omitempty"`
	Zones   []string `json:"zones,omitempty"`
	Zone    string   `json:"zone,omitempty"`
	Domain  string   `json:"domain,omitempty"`
	Stratum string   `json:"stratum,omitempty"`
	Search  string   `json:"search,omitempty"`
	Text    string   `json:"text,omitempty"`
	Name    string   `json:"name,omitempty"`
	Value   string   `json:"value,omitempty"`
	Kind    string   `json:"kind,omitempty"`
	Reason  string   `json:"reason,omitempty"`
	Cursor  string   `json:"cursor,omitempty"`
	Limit   int      `json:"limit,omitempty"`
	Shred   bool     `json:"shred,omitempty"`
	Caller  string   `json:"-"`
	IsOwner bool     `json:"-"`
}

// SpaceChip summarizes one user Space in the unified All-Spaces filter bar.
type SpaceChip struct {
	Name         string `json:"name"`
	ContextCount int    `json:"contextCount"`
	PublicCount  int    `json:"publicCount"`
	TotalCount   int    `json:"totalCount"`
}

// MemoryCard is one active, human-editable AI Memory item (Context or Public only; Vault is strictly excluded).
type MemoryCard struct {
	ID                string `json:"id"`
	Space             string `json:"space"`
	Seq               int64  `json:"seq"`
	HDP               string `json:"hdp"`
	Zone              string `json:"zone"`      // "context" | "public"
	ZoneLabel         string `json:"zoneLabel"` // "Context" | "Public"
	Domain            string `json:"domain"`
	Epoch             uint64 `json:"epoch"`
	Text              string `json:"text"`
	CreatedAt         int64  `json:"createdAt"`
	AnchorTxID        string `json:"anchorTxid,omitempty"`
	Author            string `json:"author,omitempty"`
	AuthorLabel       string `json:"authorLabel,omitempty"`
	Version           int    `json:"version"`
	HasHistory        bool   `json:"hasHistory"`
	IsHumanTruth      bool   `json:"isHumanTruth"`
	Stratum           string `json:"stratum,omitempty"`
	EpistemicBasis    string                       `json:"epistemicBasis"`
	FreshnessStatus   string                       `json:"freshnessStatus,omitempty"`
	Tainted           bool                         `json:"tainted,omitempty"`
	Provenance        *memrepo.CrossUserProvenance `json:"provenance,omitempty"`
	CanEdit           bool                         `json:"canEdit"`
	CanMakePublic     bool   `json:"canMakePublic"`
	PublicBlockReason string `json:"publicBlockReason,omitempty"`
}

// VersionNode represents one revision along a MemoryCard's non-destructive supersede chain.
type VersionNode struct {
	Version     int      `json:"version"`
	Space       string   `json:"space"`
	Seq         int64    `json:"seq"`
	HDP         string   `json:"hdp"`
	Zone        string   `json:"zone"`
	ZoneLabel   string   `json:"zoneLabel"`
	Author      string   `json:"author,omitempty"`
	AuthorLabel string   `json:"authorLabel,omitempty"`
	IsHuman     bool     `json:"isHumanTruth,omitempty"`
	Text        string   `json:"text"`
	DiffLines   []string `json:"diffLines,omitempty"`
	DiffSummary string   `json:"diffSummary,omitempty"`
	Reason      string   `json:"reason,omitempty"`
	CreatedAt   int64    `json:"createdAt"`
	IsActive    bool     `json:"isActive"`
}

// MemoryFeedResult is the unified cross-space response for `memory.feed`.
type MemoryFeedResult struct {
	OK           bool         `json:"ok"`
	ActiveSpaces []string     `json:"activeSpaces"`
	Spaces       []SpaceChip  `json:"spaces"`
	Items        []MemoryCard `json:"items"`
	ContextTotal int          `json:"contextTotal"`
	PublicTotal  int          `json:"publicTotal"`
	VaultTotal   int          `json:"vaultTotal"`
	NextCursor   string       `json:"nextCursor,omitempty"`
}

// Dispatch executes any parameterless `memory.*` or `vault.*` UI operation against App.
func Dispatch(ctx context.Context, app *service.App, req RPCRequest) (any, error) {
	if app == nil || app.Engine == nil || app.DB == nil {
		return nil, errors.New("uisurface: memory service unavailable")
	}
	if req.Caller == "" {
		if req.IsOwner {
			req.Caller = "owner"
		} else {
			req.Caller = "mcp"
		}
	}
	op := strings.ToLower(strings.TrimSpace(req.Op))
	if op == "" {
		op = "memory.feed"
	}
	switch op {
	case "memory.feed", "feed":
		feed, err := BuildMemoryFeed(ctx, app, req)
		if err == nil && feed != nil {
			EnrichMemoryCards(ctx, app, feed.Items)
			if wantSt, sErr := memindex.NormalizeStratum(req.Stratum); sErr == nil && wantSt != memindex.StratumAll {
				filtered := feed.Items[:0]
				for _, it := range feed.Items {
					if it.Stratum == wantSt {
						filtered = append(filtered, it)
					}
				}
				feed.Items = filtered
			}
		}
		return feed, err
	case "memory.add", "add":
		return execMemoryAdd(ctx, app, req)
	case "memory.edit", "edit":
		return execMemoryEdit(ctx, app, req)
	case "memory.set_zone", "set_zone":
		return execMemorySetZone(ctx, app, req)
	case "memory.delete", "delete":
		return execMemoryDelete(ctx, app, req)
	case "memory.history", "history":
		return buildMemoryHistory(ctx, app, req)
	case "vault.list":
		return BuildVaultList(ctx, app, req)
	case "vault.add":
		return execVaultAdd(ctx, app, req)
	case "vault.reveal":
		return execVaultReveal(ctx, app, req)
	case "vault.rotate":
		return execVaultRotate(ctx, app, req)
	case "vault.shred":
		return execVaultShred(ctx, app, req)
	case "vault.history":
		return BuildVaultHistory(ctx, app, req)
	default:
		return nil, fmt.Errorf("uisurface: unsupported op %q", req.Op)
	}
}

func isSystemSpace(name string) bool {
	s := strings.TrimSpace(name)
	return s == "" || strings.HasPrefix(s, "__")
}

func listUserSpaces(ctx context.Context, app *service.App) ([]string, error) {
	repos, err := app.Engine.ListRepos(ctx)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(repos))
	out := make([]string, 0, len(repos))
	for _, r := range repos {
		name := strings.TrimSpace(r.Repo)
		if isSystemSpace(name) || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

// CheckDeterministicPublicSafety runs Nektar's <1ms zero-LLM deterministic secret & Vault-span check.
func CheckDeterministicPublicSafety(space string, seq int64, text string) (bool, string) {
	low := strings.ToLower(text)
	if strings.Contains(low, "[!lock]") || strings.Contains(low, "[!only-me]") ||
		strings.Contains(low, "[lock]") || strings.Contains(low, "nektar:redacted") ||
		strings.Contains(low, "nektar_lock") || reInlineLockRef.MatchString(text) {
		return false, "Contains a sealed Vault [!LOCK] block — keep in Context or move secret to Vault"
	}
	label := fmt.Sprintf("%s#%d", space, seq)
	if err := doors.CheckPushSecretSafety(label, []byte(text)); err != nil {
		return false, "Secret detected outside Vault (" + strings.TrimPrefix(err.Error(), doors.ErrPlaintextSecretRefused.Error()+": ") + ")"
	}
	return true, ""
}

// BuildMemoryFeed returns active Context + Public cards across all (or selected) Spaces, strictly excluding Vault.
func BuildMemoryFeed(ctx context.Context, app *service.App, req RPCRequest) (*MemoryFeedResult, error) {
	allSpaces, err := listUserSpaces(ctx, app)
	if err != nil {
		return nil, err
	}
	selectedSet, activeSpaces := parseSelectedSpaces(req)
	zoneAllow, err := parseZoneAllowFilter(req)
	if err != nil {
		return nil, err
	}
	qLow := strings.ToLower(strings.TrimSpace(req.Search))
	domLow := strings.ToLower(strings.TrimSpace(req.Domain))

	res := &MemoryFeedResult{
		OK:           true,
		ActiveSpaces: activeSpaces,
		Spaces:       make([]SpaceChip, 0, len(allSpaces)),
		Items:        []MemoryCard{},
	}

	query := memoryFeedQuery{zoneAllow: zoneAllow, domLow: domLow, qLow: qLow}
	var allCards []MemoryCard
	for _, sp := range allSpaces {
		if !req.IsOwner && strings.TrimSpace(req.Caller) != "" && !app.ClientAllowsSpace(req.Caller, sp) {
			continue
		}
		query.space = sp
		query.includeCards = len(selectedSet) == 0 || selectedSet[sp]
		chip, cards := collectSpaceActiveMemoryCards(ctx, app, query)
		if chip.TotalCount > 0 || selectedSet[sp] || len(allSpaces) <= 6 {
			res.Spaces = append(res.Spaces, chip)
		}
		res.ContextTotal += chip.ContextCount
		res.PublicTotal += chip.PublicCount
		allCards = append(allCards, cards...)
	}
	if req.IsOwner {
		if vList, vErr := BuildVaultList(ctx, app, RPCRequest{IsOwner: req.IsOwner}); vErr == nil && vList != nil {
			res.VaultTotal = vList.TotalCount
		}
	}

	res.Items, res.NextCursor = sortAndPageMemoryCards(allCards, req.Cursor, req.Limit)
	return res, nil
}

func parseSelectedSpaces(req RPCRequest) (map[string]bool, []string) {
	selectedSet := make(map[string]bool)
	for _, sp := range req.Spaces {
		if c := strings.TrimSpace(sp); c != "" && !strings.EqualFold(c, "all") {
			selectedSet[c] = true
		}
	}
	if c := strings.TrimSpace(req.Space); c != "" && !strings.EqualFold(c, "all") {
		selectedSet[c] = true
	}
	active := make([]string, 0, len(selectedSet))
	for sp := range selectedSet {
		active = append(active, sp)
	}
	sort.Strings(active)
	return selectedSet, active
}

func parseZoneAllowFilter(req RPCRequest) (map[string]bool, error) {
	if len(req.Zones) == 0 && strings.TrimSpace(req.Zone) == "" {
		return map[string]bool{"context": true, "public": true}, nil
	}
	zoneAllow := make(map[string]bool)
	rawZones := append([]string{}, req.Zones...)
	if strings.TrimSpace(req.Zone) != "" {
		rawZones = append(rawZones, req.Zone)
	}
	for _, rz := range rawZones {
		if strings.EqualFold(strings.TrimSpace(rz), "all") {
			zoneAllow["context"], zoneAllow["public"] = true, true
			continue
		}
		t, _, err := fraglaw.ParseAccessZone(rz)
		if err != nil {
			return nil, err
		}
		if t < memengine.LockedNoteLevel {
			zoneAllow[fraglaw.AccessZoneWire(t)] = true
		}
	}
	return zoneAllow, nil
}

func sortAndPageMemoryCards(allCards []MemoryCard, rawCursor string, rawLimit int) ([]MemoryCard, string) {
	sort.Slice(allCards, func(i, j int) bool {
		if allCards[i].CreatedAt != allCards[j].CreatedAt {
			return allCards[i].CreatedAt > allCards[j].CreatedAt
		}
		if allCards[i].Space != allCards[j].Space {
			return allCards[i].Space < allCards[j].Space
		}
		return allCards[i].Seq > allCards[j].Seq
	})
	offset := 0
	if c := strings.TrimSpace(rawCursor); c != "" {
		if n, err := strconv.Atoi(c); err == nil && n >= 0 {
			offset = n
		}
	}
	limit := rawLimit
	if limit <= 0 || limit > 200 {
		limit = 80
	}
	if offset >= len(allCards) {
		return []MemoryCard{}, ""
	}
	end := offset + limit
	nextCursor := ""
	if end < len(allCards) {
		nextCursor = strconv.Itoa(end)
	} else {
		end = len(allCards)
	}
	return allCards[offset:end], nextCursor
}

func isSkippedMemoryRecord(r store.FragmentRecord, sup map[int64]int64) bool {
	if r.Forgotten || r.Level >= memengine.LockedNoteLevel || sup[r.Seq] > 0 || r.RecordClass == "trace" {
		return true
	}
	switch r.Class {
	case "retraction", "corroboration", "doc_spine":
		return true
	}
	return false
}

func supersedesTarget(rec store.FragmentRecord, sp string) (int64, string) {
	if prov, err := core.ParseProvenance(rec.Provenance); err == nil {
		for _, e := range prov.Refines {
			if e.Kind == core.RefinementSupersedes && (e.TargetShard == "" || e.TargetShard == sp) && e.TargetSeq > 0 {
				return e.TargetSeq, e.Reason
			}
		}
	}
	if rec.Supersedes > 0 {
		return rec.Supersedes, ""
	}
	return 0, ""
}

func countSupersedeAncestors(bySeq map[int64]store.FragmentRecord, start store.FragmentRecord) int {
	depth := 1
	seen := map[int64]bool{start.Seq: true}
	cur := start
	for depth < 64 {
		prevSeq, _ := supersedesTarget(cur, cur.Shard)
		if prevSeq == 0 || seen[prevSeq] {
			break
		}
		prev, ok := bySeq[prevSeq]
		if !ok {
			depth++
			break
		}
		seen[prevSeq] = true
		depth++
		cur = prev
	}
	return depth
}

type memoryFeedQuery struct {
	space        string
	zoneAllow    map[string]bool
	domLow       string
	qLow         string
	includeCards bool
}

func collectSpaceActiveMemoryCards(ctx context.Context, app *service.App, q memoryFeedQuery) (SpaceChip, []MemoryCard) {
	chip := SpaceChip{Name: q.space}
	frags, err := app.DB.ListFragments(q.space)
	if err != nil || len(frags) == 0 {
		return chip, nil
	}
	bySeq := make(map[int64]store.FragmentRecord, len(frags))
	for _, f := range frags {
		bySeq[f.Seq] = f
	}
	sup := app.Engine.CollectSupersededSeqs(q.space)
	var cards []MemoryCard
	for _, r := range frags {
		if isSkippedMemoryRecord(r, sup) {
			continue
		}
		zWire := fraglaw.AccessZoneWire(r.Level)
		if zWire == "public" {
			chip.PublicCount++
		} else {
			chip.ContextCount++
		}
		chip.TotalCount++
		if !q.includeCards || !q.zoneAllow[zWire] {
			continue
		}
		if card, ok := buildSingleMemoryCard(ctx, app, r, zWire, q, bySeq); ok {
			cards = append(cards, card)
		}
	}
	return chip, cards
}

func buildSingleMemoryCard(
	ctx context.Context, app *service.App, r store.FragmentRecord,
	zWire string, q memoryFeedQuery, bySeq map[int64]store.FragmentRecord,
) (MemoryCard, bool) {
	dom := fraglaw.ExtractFragmentDomain(r)
	if q.domLow != "" && strings.ToLower(dom) != q.domLow {
		return MemoryCard{}, false
	}
	plain, ok := app.Engine.OpenFragmentPlaintext(ctx, r, memengine.OpenPlaintextOpts{Principal: memengine.OwnerPrincipal()})
	if !ok {
		return MemoryCard{}, false
	}
	cleanText := strings.TrimSpace(reInlineLockRef.ReplaceAllString(string(plain), "[🔒 Moved to Vault]"))
	if cleanText == "" {
		return MemoryCard{}, false
	}
	if q.qLow != "" && !strings.Contains(strings.ToLower(cleanText), q.qLow) && !strings.Contains(strings.ToLower(q.space), q.qLow) && !strings.Contains(strings.ToLower(dom), q.qLow) {
		return MemoryCard{}, false
	}
	ep := max(r.LatticeEpoch, 1)
	isAuth := fragstore.IsAuthorityFragment(ctx, app.DB, q.space, r.Seq)
	var basis, frStatus string
	if app.Index != nil {
		basis, _, _ = app.Index.GetNoteEpistemicBasis(ctx, q.space, r.Seq)
		frStatus = string(app.Index.EvaluateNoteFreshness(ctx, q.space, r.Seq, r.CreatedAt, "").Status)
	}
	if basis == "" {
		basis = memindex.EpistemicOwnerAsserted
	}
	ver := countSupersedeAncestors(bySeq, r)
	canPub, blockWhy := true, ""
	if zWire != "public" {
		canPub, blockWhy = CheckDeterministicPublicSafety(q.space, r.Seq, string(plain))
	}
	return MemoryCard{
		ID:                fmt.Sprintf("%s#%d", q.space, r.Seq),
		Space:             q.space,
		Seq:               r.Seq,
		HDP:               r.HDP,
		Zone:              zWire,
		ZoneLabel:         fraglaw.AccessZoneName(r.Level),
		Domain:            dom,
		Epoch:             ep,
		Text:              cleanText,
		CreatedAt:         r.CreatedAt,
		AnchorTxID:        r.AnchorTxID,
		Version:           ver,
		HasHistory:        ver > 1,
		IsHumanTruth:      isAuth || basis == memindex.EpistemicOwnerAsserted,
		EpistemicBasis:    basis,
		FreshnessStatus:   frStatus,
		CanEdit:           true,
		CanMakePublic:     canPub,
		PublicBlockReason: blockWhy,
	}, true
}

func execMemoryAdd(ctx context.Context, app *service.App, req RPCRequest) (any, error) {
	txt := strings.TrimSpace(req.Text)
	if txt == "" {
		return nil, errors.New("memory.add: text is required")
	}
	sp := strings.TrimSpace(req.Space)
	if sp == "" || strings.EqualFold(sp, "all") {
		sp = memengine.PersonalSpace
	}
	tier, isPub, err := fraglaw.ParseAccessZone(req.Zone)
	if err != nil {
		return nil, err
	}
	if tier >= memengine.LockedNoteLevel {
		return execVaultAdd(ctx, app, RPCRequest{Space: sp, Name: req.Name, Value: txt, Caller: req.Caller, IsOwner: req.IsOwner})
	}
	if isPub {
		if ok, why := CheckDeterministicPublicSafety(sp, 0, txt); !ok {
			return nil, fmt.Errorf("ERR_PUBLIC_SECRET_BLOCKED: %s", why)
		}
	}
	res, err := app.Remember(ctx, req.Caller, memengine.RememberInput{
		Shard:  sp,
		Branch: "main",
		Domain: strings.TrimSpace(req.Domain),
		Level:  tier,
		Public: isPub,
		Text:   txt,
	})
	if err != nil {
		return nil, err
	}
	if req.IsOwner {
		_, _ = app.SetFragmentAuthority(ctx, "owner", sp, res.Seq, true)
	}
	return map[string]any{"ok": true, "space": sp, "seq": res.Seq, "zone": fraglaw.AccessZoneWire(tier), "hdp": res.HDP}, nil
}

func execMemoryEdit(ctx context.Context, app *service.App, req RPCRequest) (any, error) {
	sp := strings.TrimSpace(req.Space)
	txt := strings.TrimSpace(req.Text)
	if sp == "" || req.Seq <= 0 || txt == "" {
		return nil, errors.New("memory.edit: space, seq > 0, and non-empty text are required")
	}
	oldRec, err := app.DB.GetFragment(sp, req.Seq)
	if err != nil || oldRec.Seq == 0 || oldRec.Forgotten {
		return nil, fmt.Errorf("memory.edit: %s#%d not found", sp, req.Seq)
	}
	if oldRec.Level >= memengine.LockedNoteLevel {
		return nil, errors.New("memory.edit: Vault items must be rotated via vault.rotate")
	}
	targetTier, targetPub := oldRec.Level, oldRec.Public
	if strings.TrimSpace(req.Zone) != "" {
		t, p, zErr := fraglaw.ParseAccessZone(req.Zone)
		if zErr != nil {
			return nil, zErr
		}
		if t >= memengine.LockedNoteLevel {
			return nil, errors.New("memory.edit: cannot set zone=vault on Context/Public memory; use vault.add")
		}
		targetTier, targetPub = t, p
	}
	if targetPub {
		if ok, why := CheckDeterministicPublicSafety(sp, req.Seq, txt); !ok {
			return nil, fmt.Errorf("ERR_PUBLIC_SECRET_BLOCKED: %s", why)
		}
	}
	why := strings.TrimSpace(req.Reason)
	if why == "" {
		why = "edited by human"
	}
	rem, err := app.Remember(ctx, req.Caller, memengine.RememberInput{
		Shard:  sp,
		Branch: "main",
		Level:  targetTier,
		Public: targetPub,
		Domain: fraglaw.ExtractFragmentDomain(oldRec),
		Class:  oldRec.Class,
		Text:   txt,
		Refines: []core.RefinementEdge{{
			Kind: core.RefinementSupersedes, TargetShard: sp, TargetSeq: oldRec.Seq,
			TargetHDP: oldRec.HDP, TargetLeaf: oldRec.Leaf, Reason: why,
		}},
	})
	if err != nil {
		return nil, err
	}
	if app.Index != nil {
		_ = app.Index.DeleteFragment(ctx, sp, oldRec.Seq)
	}
	if req.IsOwner {
		_, _ = app.SetFragmentAuthority(ctx, "owner", sp, oldRec.Seq, false)
		_, _ = app.SetFragmentAuthority(ctx, "owner", sp, rem.Seq, true)
	}
	return map[string]any{
		"ok":              true,
		"space":           sp,
		"oldSeq":          oldRec.Seq,
		"seq":             rem.Seq,
		"zone":            fraglaw.AccessZoneWire(targetTier),
		"isHumanTruth":    req.IsOwner,
		"supersededBySeq": rem.Seq,
	}, nil
}

func execMemorySetZone(ctx context.Context, app *service.App, req RPCRequest) (any, error) {
	sp := strings.TrimSpace(req.Space)
	if sp == "" || req.Seq <= 0 || strings.TrimSpace(req.Zone) == "" {
		return nil, errors.New("memory.set_zone: space, seq > 0, and zone (context|public) are required")
	}
	oldRec, err := app.DB.GetFragment(sp, req.Seq)
	if err != nil || oldRec.Seq == 0 || oldRec.Forgotten {
		return nil, fmt.Errorf("memory.set_zone: %s#%d not found", sp, req.Seq)
	}
	if oldRec.Level >= memengine.LockedNoteLevel {
		return nil, errors.New("memory.set_zone: Vault secrets can never be moved into Context or Public")
	}
	plain, ok := app.Engine.OpenFragmentPlaintext(ctx, oldRec, memengine.OpenPlaintextOpts{Principal: memengine.OwnerPrincipal()})
	if !ok {
		return nil, fmt.Errorf("memory.set_zone: unable to read %s#%d", sp, req.Seq)
	}
	req.Text = string(plain)
	req.Reason = "switched visibility to " + strings.ToLower(strings.TrimSpace(req.Zone))
	return execMemoryEdit(ctx, app, req)
}

func execMemoryDelete(ctx context.Context, app *service.App, req RPCRequest) (any, error) {
	sp := strings.TrimSpace(req.Space)
	if sp == "" || req.Seq <= 0 {
		return nil, errors.New("memory.delete: space and seq > 0 are required")
	}
	if req.Shred {
		if !req.IsOwner {
			return nil, errors.New("memory.delete: permanent cryptographic shred requires human owner authorization")
		}
		_, _ = app.SetFragmentAuthority(ctx, "owner", sp, req.Seq, false)
		if err := app.Engine.Forget(ctx, sp, req.Seq); err != nil {
			return nil, err
		}
		if app.Index != nil {
			_ = app.Index.DeleteFragment(ctx, sp, req.Seq)
		}
		return map[string]any{"ok": true, "space": sp, "seq": req.Seq, "disposition": "shredded"}, nil
	}
	if req.IsOwner {
		_, _ = app.SetFragmentAuthority(ctx, "owner", sp, req.Seq, false)
	}
	supRes, err := app.Supersede(ctx, req.Caller, sp, req.Seq, "", firstNonEmptyStr(req.Reason, "deleted from active memory"))
	if err != nil {
		return nil, err
	}
	return supRes, nil
}

func buildMemoryHistory(ctx context.Context, app *service.App, req RPCRequest) (any, error) {
	sp := strings.TrimSpace(req.Space)
	if sp == "" || req.Seq <= 0 {
		return nil, errors.New("memory.history: space and seq > 0 are required")
	}
	if !req.IsOwner && strings.TrimSpace(req.Caller) != "" && !app.ClientAllowsSpace(req.Caller, sp) {
		return nil, fmt.Errorf("memory.history: access denied to space %q for client %q", sp, req.Caller)
	}
	frags, err := app.DB.ListFragments(sp)
	if err != nil {
		return nil, err
	}
	bySeq := make(map[int64]store.FragmentRecord, len(frags))
	nextBySeq := make(map[int64]int64)
	for _, f := range frags {
		bySeq[f.Seq] = f
		if prevSeq, _ := supersedesTarget(f, sp); prevSeq > 0 {
			nextBySeq[prevSeq] = f.Seq
		}
	}
	tipSeq := req.Seq
	seenFwd := map[int64]bool{tipSeq: true}
	for nextBySeq[tipSeq] > 0 && !seenFwd[nextBySeq[tipSeq]] {
		tipSeq = nextBySeq[tipSeq]
		seenFwd[tipSeq] = true
	}
	var chain []store.FragmentRecord
	curSeq := tipSeq
	seenBack := map[int64]bool{}
	for curSeq > 0 && !seenBack[curSeq] {
		rec, ok := bySeq[curSeq]
		if !ok {
			break
		}
		seenBack[curSeq] = true
		chain = append(chain, rec)
		prev, _ := supersedesTarget(rec, sp)
		curSeq = prev
	}
	nodes := make([]VersionNode, 0, len(chain))
	for i := len(chain) - 1; i >= 0; i-- {
		r := chain[i]
		if r.Level >= memengine.LockedNoteLevel {
			continue
		}
		var txt string
		if !r.Forgotten {
			if p, ok := app.Engine.OpenFragmentPlaintext(ctx, r, memengine.OpenPlaintextOpts{Principal: memengine.OwnerPrincipal()}); ok {
				txt = strings.TrimSpace(reInlineLockRef.ReplaceAllString(string(p), "[🔒 Moved to Vault]"))
			}
		} else {
			txt = "[shredded]"
		}
		_, why := supersedesTarget(r, sp)
		nodes = append(nodes, VersionNode{
			Version:   len(nodes) + 1,
			Space:     sp,
			Seq:       r.Seq,
			HDP:       r.HDP,
			Zone:      fraglaw.AccessZoneWire(r.Level),
			ZoneLabel: fraglaw.AccessZoneName(r.Level),
			Text:      txt,
			Reason:    why,
			CreatedAt: r.CreatedAt,
			IsActive:  r.Seq == tipSeq && r.Class != "retraction" && !r.Forgotten,
		})
	}
	enrichVersionNodes(ctx, app, sp, nodes)
	curAuthor, curAuthorLabel := "", ""
	if n := len(nodes); n > 0 {
		curAuthor, curAuthorLabel = nodes[n-1].Author, nodes[n-1].AuthorLabel
	}
	return map[string]any{
		"ok":             true,
		"space":          sp,
		"tipSeq":         tipSeq,
		"currentVersion": len(nodes),
		"author":         curAuthor,
		"authorLabel":    curAuthorLabel,
		"readOnly":       true,
		"versions":       nodes,
		"history":        nodes,
	}, nil
}

func firstNonEmptyStr(vals ...string) string {
	return sysutil.FirstNonEmpty(vals...)
}

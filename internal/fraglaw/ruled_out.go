package fraglaw

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
)

const (
	// RuledOutClass marks durable dead-end / exclusion fragments ("::EXCLUDE{...}") for fast filtering.
	RuledOutClass = "ruled_out"
	// MaxRuledOutPreHookCards caps durable exclusions injected into any single prompt pre-hook.
	MaxRuledOutPreHookCards = 3
	// MaxRuledOutPreHookBytes caps the pre-hook warning section inside the 1,800 B total hook budget.
	MaxRuledOutPreHookBytes = 360
)

// RuledOutInput captures the simple 2-field human form (+ optional alternative & opt-in gate).
type RuledOutInput struct {
	Space         string `json:"space,omitempty"`
	AllProjects   bool   `json:"allProjects,omitempty"`
	Rejected      string `json:"rejected"`
	Reason        string `json:"reason"`
	UseInstead    string `json:"useInstead,omitempty"`
	Domain        string `json:"domain,omitempty"`
	TargetPattern string `json:"targetPattern,omitempty"`
	TemplateKind  string `json:"templateKind,omitempty"`
	EnforceGate   bool   `json:"enforceGate,omitempty"`
	Public        bool   `json:"public,omitempty"`
}

// RuledOutCard is the plain-English projection of one active durable `::EXCLUDE{...}` fragment.
type RuledOutCard struct {
	Space        string `json:"space"`
	Seq          int64  `json:"seq"`
	HDP          string `json:"hdp,omitempty"`
	ExcludeID    string `json:"excludeId"`
	Rejected     string `json:"rejected"`
	Reason       string `json:"reason"`
	UseInstead   string `json:"useInstead,omitempty"`
	Domain       string `json:"domain,omitempty"`
	AllProjects  bool   `json:"allProjects,omitempty"`
	Confirmed    bool   `json:"confirmed,omitempty"`
	ReCheck      bool   `json:"reCheck,omitempty"`
	DriftNote    string `json:"driftNote,omitempty"`
	EnforcedGate bool   `json:"enforcedGate,omitempty"`
	Writer       string `json:"writer,omitempty"`
	CreatedAt    int64  `json:"createdAt,omitempty"`
	RawBlock     string `json:"rawBlock"`
}

// RuledOutCandidate exposes one unpromoted session DiscardedAttempt for 1-click owner confirmation.
type RuledOutCandidate struct {
	Space     string `json:"space"`
	SessionID string `json:"sessionId"`
	Client    string `json:"client,omitempty"`
	Rejected  string `json:"rejected"`
	Goal      string `json:"goal,omitempty"`
	Scope     string `json:"scope,omitempty"`
}

// RuledOutSaveResult returns the committed fragment and optional compiled Active Law gate.
type RuledOutSaveResult struct {
	OK           bool                    `json:"ok"`
	Card         RuledOutCard            `json:"card"`
	CommitHash   string                  `json:"commitHash,omitempty"`
	EnforcedLaw  *PromoteActiveLawResult `json:"enforcedLaw,omitempty"`
	EnforceError string                  `json:"enforceError,omitempty"`
}

func sanitizeExcludeVal(s string) string {
	rep := strings.NewReplacer("|", "/", "{", "(", "}", ")", ";", ",", "\r", " ", "\n", " ")
	return strings.Join(strings.Fields(rep.Replace(strings.TrimSpace(s))), " ")
}

func excludeSlug(rejected string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(rejected)) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
		if b.Len() >= 32 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "ruled-out"
	}
	return out
}

// BuildRuledOutBlock encodes RuledOutInput into canonical `::EXCLUDE{...}` syntax compatible with
// ilang.PromoteExcludeToFact and service.ConfirmBrainExclude.
func BuildRuledOutBlock(in RuledOutInput, ownerConfirmed bool) (id, block string, err error) {
	rej := sanitizeExcludeVal(in.Rejected)
	why := sanitizeExcludeVal(in.Reason)
	alt := sanitizeExcludeVal(in.UseInstead)
	if rej == "" {
		return "", "", errors.New("ruled_out: 'rejected' (what was ruled out) is required")
	}
	if why == "" {
		return "", "", errors.New("ruled_out: 'reason' (why it was ruled out) is required")
	}
	id = excludeSlug(rej)
	cands := rej
	left := "none"
	if alt != "" {
		cands = rej + ";" + alt
		left = alt
	}
	by, conf := "agent_inferred", "tentative"
	if ownerConfirmed {
		by, conf = "owner_confirmed", "confirmed"
	}
	// Avoid unbalanced parentheses inside out:<rej>(<why>).
	whySafe := strings.NewReplacer("(", "[", ")", "]").Replace(why)
	today := time.Now().UTC().Format("2006-01-02")
	block = fmt.Sprintf("::EXCLUDE{%s|candidates:%s|out:%s(%s)|left:%s|by:%s|conf:%s|last:%s}",
		id, cands, rej, whySafe, left, by, conf, today)
	return id, block, nil
}

// ParseRuledOutBlock parses the first canonical `::EXCLUDE{...}` declaration inside text.
func ParseRuledOutBlock(text string) (RuledOutCard, bool) {
	for line := range strings.SplitSeq(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, "::EXCLUDE{") {
			continue
		}
		blk, err := core.ParseProvenanceBlock(t)
		if err != nil || blk.Kind != "EXCLUDE" {
			continue
		}
		eid := firstNonEmpty(blk.Entity, blk.KV["id"], "ruled-out")
		outSpec := strings.TrimSpace(blk.KV["out"])
		rej, reason := parseExcludeOutField(outSpec)
		if rej == "" {
			rej = firstNonEmpty(strings.Split(blk.KV["candidates"], ";")[0], eid)
		}
		left := strings.TrimSpace(blk.KV["left"])
		if strings.EqualFold(left, "none") {
			left = ""
		}
		conf := strings.EqualFold(blk.KV["conf"], "confirmed") || strings.EqualFold(blk.KV["by"], "owner_confirmed")
		return RuledOutCard{
			ExcludeID:  eid,
			Rejected:   rej,
			Reason:     reason,
			UseInstead: left,
			Confirmed:  conf,
			Writer:     strings.TrimSpace(blk.KV["by"]),
			RawBlock:   t,
		}, true
	}
	return RuledOutCard{}, false
}

func parseExcludeOutField(raw string) (rejected, reason string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	// Support semicolon-separated multiple out items by taking the first human-facing entry.
	if idx := strings.IndexByte(s, ';'); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if open := strings.IndexByte(s, '('); open > 0 && strings.HasSuffix(s, ")") {
		return strings.TrimSpace(s[:open]), strings.TrimSpace(s[open+1 : len(s)-1])
	}
	return s, ""
}

// RuledOutListOptions configures active Ruled Out card listing and relevance ranking.
type RuledOutListOptions struct {
	Space           string
	Query           string
	CWD             string
	IncludePersonal bool
	Limit           int
}

// ListRuledOutCards returns active durable `::EXCLUDE{...}` cards across space (and optionally
// cross-project "personal"), enriched with CodePins drift (`ReCheck`) and Active Law gate flags.
func ListRuledOutCards(ctx context.Context, env Env, opts RuledOutListOptions) ([]RuledOutCard, error) {
	if env.DB == nil || env.Engine == nil {
		return nil, nil
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 50
	}
	sp := firstNonEmpty(opts.Space, memengine.PersonalSpace)
	spaces := []string{sp}
	if opts.IncludePersonal && !strings.EqualFold(sp, memengine.PersonalSpace) {
		spaces = append(spaces, memengine.PersonalSpace)
	}
	var cards []RuledOutCard
	for _, target := range spaces {
		recs, err := env.DB.ListFragments(target)
		if err != nil {
			continue
		}
		sup := env.Engine.CollectSupersededSeqs(target)
		for _, r := range recs {
			if r.Forgotten || r.Level >= memengine.LockedNoteLevel || r.Class == "retraction" || r.RecordClass == "trace" || sup[r.Seq] > 0 {
				continue
			}
			card, ok := decodeRuledOutFragment(ctx, env, target, r, opts.CWD)
			if !ok {
				continue
			}
			cards = append(cards, card)
		}
	}
	qTokens := queryTokens(opts.Query)
	sort.SliceStable(cards, func(i, j int) bool {
		si := scoreRuledOutCard(cards[i], qTokens)
		sj := scoreRuledOutCard(cards[j], qTokens)
		if si != sj {
			return si > sj
		}
		return cards[i].CreatedAt > cards[j].CreatedAt
	})
	if len(cards) > limit {
		cards = cards[:limit]
	}
	return cards, nil
}

func decodeRuledOutFragment(ctx context.Context, env Env, space string, r store.FragmentRecord, cwd string) (RuledOutCard, bool) {
	plain, ok := env.Engine.OpenFragmentPlaintext(ctx, r, memengine.OpenPlaintextOpts{Principal: memengine.OwnerPrincipal()})
	if !ok {
		return RuledOutCard{}, false
	}
	text := string(plain)
	if r.Class != RuledOutClass && !strings.Contains(text, "::EXCLUDE{") {
		return RuledOutCard{}, false
	}
	card, parsed := ParseRuledOutBlock(text)
	if !parsed {
		return RuledOutCard{}, false
	}
	card.Space = space
	card.Seq = r.Seq
	card.HDP = r.HDP
	card.Domain = ExtractFragmentDomain(r)
	card.AllProjects = strings.EqualFold(space, memengine.PersonalSpace)
	card.CreatedAt = r.CreatedAt
	card.EnforcedGate = fragstore.HasActiveLawGate(ctx, env.DB, space, r.Seq)
	applyRuledOutFreshness(ctx, env, &card, r.CreatedAt, cwd)
	return card, true
}

func applyRuledOutFreshness(ctx context.Context, env Env, card *RuledOutCard, createdAt int64, cwd string) {
	if env.Index == nil {
		return
	}
	fr := env.Index.EvaluateNoteFreshness(ctx, card.Space, card.Seq, createdAt, cwd)
	if fr.Status != "drifted" && fr.Status != "stale" {
		return
	}
	card.ReCheck = true
	switch {
	case len(fr.DriftedFiles) > 0:
		card.DriftNote = "changed: " + strings.Join(fr.DriftedFiles, ", ")
	case len(fr.MissingFiles) > 0:
		card.DriftNote = "missing: " + strings.Join(fr.MissingFiles, ", ")
	default:
		card.DriftNote = fr.FreshnessBasis
	}
}

func queryTokens(q string) []string {
	var out []string
	for _, tok := range strings.FieldsFunc(strings.ToLower(q), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' && r != '-'
	}) {
		if len(tok) >= 3 && !slices.Contains(out, tok) {
			out = append(out, tok)
		}
	}
	return out
}

func scoreRuledOutCard(c RuledOutCard, qTokens []string) int {
	score := 0
	if len(qTokens) > 0 {
		hay := strings.ToLower(c.Rejected + " " + c.Reason + " " + c.UseInstead + " " + c.Domain)
		for _, tok := range qTokens {
			if strings.Contains(hay, tok) {
				score += 10
			}
		}
	}
	if c.EnforcedGate {
		score += 4
	}
	if c.Confirmed {
		score += 2
	}
	return score
}

// ListRuledOutCandidates returns unpromoted session DiscardedAttempts for 1-click promotion in Needs You.
func ListRuledOutCandidates(ctx context.Context, env Env, space string, limit int) ([]RuledOutCandidate, error) {
	if env.Index == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 8
	}
	caps, err := env.Index.SearchSessions(ctx, "", strings.TrimSpace(space), limit*2)
	if err != nil {
		return nil, err
	}
	existing, _ := ListRuledOutCards(ctx, env, RuledOutListOptions{Space: space, IncludePersonal: true, Limit: 64})
	seen := make(map[string]bool, len(existing))
	for _, ex := range existing {
		seen[strings.ToLower(ex.Rejected)] = true
	}
	var out []RuledOutCandidate
	for _, c := range caps {
		if len(c.DiscardedAttempts) == 0 || (c.PromotedSeq > 0 && !c.IsDiscarded()) {
			continue
		}
		rej := strings.TrimSpace(c.DiscardedAttempts[len(c.DiscardedAttempts)-1])
		if rej == "" || seen[strings.ToLower(rej)] {
			continue
		}
		seen[strings.ToLower(rej)] = true
		scope := strings.Join(c.FilesModified, ", ")
		if scope == "" {
			scope = strings.Join(c.FilesTouched, ", ")
		}
		out = append(out, RuledOutCandidate{
			Space:     firstNonEmpty(c.Space, space),
			SessionID: c.SessionID,
			Client:    c.Client,
			Rejected:  rej,
			Goal:      c.PromptGoal,
			Scope:     scope,
		})
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// FormatRuledOutPreHookLines compacts up to 3 relevant Ruled Out cards inside maxBytes (default 360 B).
func FormatRuledOutPreHookLines(cards []RuledOutCard, maxBytes int) []string {
	if maxBytes <= 0 {
		maxBytes = MaxRuledOutPreHookBytes
	}
	var out []string
	used := 0
	for _, c := range cards {
		tag := fmt.Sprintf("RULED OUT #%d", c.Seq)
		if c.ReCheck {
			tag = fmt.Sprintf("RE-CHECK #%d", c.Seq)
		}
		line := fmt.Sprintf("[%s] %s — %s", tag, c.Rejected, c.Reason)
		if c.UseInstead != "" {
			line += " (use " + c.UseInstead + ")"
		}
		if c.ReCheck {
			line += " [code changed; cite old reason before retrying]"
		}
		if len(line) > 160 {
			line = line[:157] + "..."
		}
		if used+len(line)+2 > maxBytes && len(out) > 0 {
			break
		}
		out = append(out, line)
		used += len(line) + 2
		if len(out) >= MaxRuledOutPreHookCards {
			break
		}
	}
	return out
}

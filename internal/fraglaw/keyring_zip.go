package fraglaw

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

var (
	ErrLockedVaultKeyRingForbidden = errors.New("service: Locked Vault secrets (wire >= 80) can never be included in a scoped handoff KeyRing")
	reNoteSlugSafe                 = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)
	reJudgeShardSafe               = regexp.MustCompile(`[^a-z0-9_-]+`)
)

// Env bundles shared dependencies for Fragment Governance, KeyRing Lattice, and Memory Defense operations.
type Env struct {
	DB                       *store.DB
	Port                     *chain.Port
	Engine                   *memengine.Service
	Index                    *memindex.Index
	Judge                    *judgebridge.Client
	OwnerPubHex              func(context.Context) string
	ClientAllowsSpace        func(clientID, space string, readOnly bool) bool
	IsOwnerWriter            func(clientID string) bool
	ClassifyUntrusted        func(clientID, source string) (string, bool)
	IsProtectedPath          func(relPath string) bool
	CheckUntrustedShield     func(ctx context.Context, clientID string, in *memengine.RememberInput, recordLog bool) error
	CheckNormalizeBrainWrite func(ctx context.Context, in *memengine.RememberInput) error
	ErrProvenanceRejected    error
}

type ScopedBrainKeyRingInput struct {
	Space           string   `json:"space"`
	Label           string   `json:"label,omitempty"`
	PublicOnly      bool     `json:"publicOnly,omitempty"`
	AllowedTiers    []int    `json:"allowedTiers,omitempty"`
	AllowedDomains  []string `json:"allowedDomains,omitempty"`
	MinEpoch        uint64   `json:"minEpoch,omitempty"`
	MaxEpoch        uint64   `json:"maxEpoch,omitempty"`
	ExpiresAt       int64    `json:"expiresAt,omitempty"`
	RecipientPubHex string   `json:"recipientPubHex,omitempty"`
}

func AccessZoneName(tier int) string {
	switch {
	case tier <= 0:
		return "Public"
	case tier < memengine.LockedNoteLevel:
		return "Context"
	default:
		return "Vault"
	}
}

func AccessZoneWire(tier int) string {
	switch {
	case tier <= 0:
		return "public"
	case tier < memengine.LockedNoteLevel:
		return "context"
	default:
		return "vault"
	}
}

// ParseAccessZone maps canonical one-word zones ("public" | "context" | "vault") and legacy
// wire aliases ("working_memory" | "locked_vault") to their numeric CLKA tier and public flag.
func ParseAccessZone(rawZone string) (tier int, public bool, err error) {
	switch strings.ToLower(strings.TrimSpace(rawZone)) {
	case "":
		return memengine.DefaultPrivateNoteLevel, false, nil
	case "public":
		return 0, true, nil
	case "context", "working_memory", "working-memory", "working", "private":
		return memengine.DefaultPrivateNoteLevel, false, nil
	case "vault", "locked_vault", "locked-vault", "locked", "secrets", "secret":
		return memengine.LockedNoteLevel, false, nil
	default:
		return 0, false, fmt.Errorf("invalid zone %q (hint: use \"public\", \"context\", or \"vault\")", rawZone)
	}
}

func ExtractFragmentDomain(rec store.FragmentRecord) string {
	if len(rec.KeyedMeta) > 0 {
		var env lattice.SealedEnvelope
		if json.Unmarshal(rec.KeyedMeta, &env) == nil && strings.TrimSpace(env.Domain) != "" {
			return strings.TrimSpace(env.Domain)
		}
	}
	return lattice.DefaultDomain
}

func SanitizeJudgeShard(space string) string {
	low := strings.ToLower(strings.TrimSpace(space))
	low = strings.Trim(reJudgeShardSafe.ReplaceAllString(low, "-"), "-_")
	if low == "" {
		return "personal"
	}
	if len(low) > 48 {
		low = low[:48]
	}
	return low
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func IssueScopedBrainKeyRing(ctx context.Context, env Env, in ScopedBrainKeyRingInput, persistMeta bool, label string) (*lattice.KeyRing, error) {
	if env.Engine == nil || env.Engine.Lattice() == nil || env.Port == nil {
		return nil, errors.New("service: engine or chain port unavailable")
	}
	sp := firstNonEmpty(in.Space, memengine.PersonalSpace)
	tiers := in.AllowedTiers
	if len(tiers) == 0 {
		if in.PublicOnly {
			tiers = []int{0}
		} else {
			tiers = []int{0, memengine.DefaultPrivateNoteLevel}
		}
	}
	for _, t := range tiers {
		if t >= memengine.LockedNoteLevel || t < 0 {
			return nil, ErrLockedVaultKeyRingForbidden
		}
	}
	curEpoch := env.Engine.Lattice().CurrentEpoch(sp)
	if curEpoch == 0 {
		curEpoch = 1
	}
	minE, maxE := in.MinEpoch, in.MaxEpoch
	if minE == 0 {
		minE = 1
	}
	if maxE == 0 {
		maxE = curEpoch
	}
	if minE > maxE {
		return nil, fmt.Errorf("service: invalid epoch window [%d..%d]", minE, maxE)
	}
	doms := in.AllowedDomains
	if len(doms) == 0 {
		doms = []string{lattice.DefaultDomain}
	}
	pubHex, err := env.Port.SigningPubKeyHex(ctx)
	if err != nil {
		return nil, err
	}
	issuedAt := time.Now().Unix()
	kr, err := env.Engine.Lattice().IssueKeyRing(ctx, lattice.KeyRingRequest{
		PrincipalPubHex: strings.TrimSpace(in.RecipientPubHex),
		IssuedAt:        issuedAt,
		ExpiresAt:       in.ExpiresAt,
		Grants: []lattice.KeyRingGrantRequest{{
			Shard:          sp,
			MinEpoch:       minE,
			MaxEpoch:       maxE,
			AllowedTiers:   tiers,
			AllowedDomains: doms,
		}},
	}, func(digest32 []byte) (string, string, error) {
		sig, sErr := env.Port.SignDigest(ctx, digest32)
		if sErr != nil {
			return "", "", sErr
		}
		return hex.EncodeToString(sig), pubHex, nil
	})
	if err != nil {
		return nil, err
	}
	if persistMeta && env.DB != nil && strings.TrimSpace(kr.ClearanceRoot) != "" {
		tierSet := make(map[int]bool, len(tiers))
		for _, t := range tiers {
			tierSet[t] = true
		}
		zJSON, _ := json.Marshal(sortedAccessZoneNames(tierSet))
		dJSON, _ := json.Marshal(doms)
		_ = fragstore.SaveIssuedKeyRing(ctx, env.DB, fragstore.IssuedKeyRingMeta{
			ClearanceRoot: kr.ClearanceRoot,
			Space:         sp,
			Label:         strings.TrimSpace(label),
			AllowedZones:  string(zJSON),
			Domains:       string(dJSON),
			MinEpoch:      minE,
			MaxEpoch:      maxE,
			RecipientPub:  strings.TrimSpace(in.RecipientPubHex),
			IssuedUnix:    issuedAt,
			ExpiresUnix:   in.ExpiresAt,
		})
	}
	return kr, nil
}

func ValidateBrainKeyRingGrant(kr *lattice.KeyRing, sp string) (*lattice.ClearanceGrant, map[int]bool, error) {
	var matchedGrant *lattice.ClearanceGrant
	allowedTierSet := make(map[int]bool)
	for i := range kr.Grants {
		gr := &kr.Grants[i]
		for _, t := range gr.Scope.AllowedTiers {
			if t >= memengine.LockedNoteLevel {
				return nil, nil, ErrLockedVaultKeyRingForbidden
			}
		}
		if gr.Scope.Shard == sp {
			mergeMatchedBrainGrant(&matchedGrant, allowedTierSet, gr)
		}
	}
	if matchedGrant == nil {
		return nil, nil, fmt.Errorf("service: KeyRing holds no grant for Space %q", sp)
	}
	return matchedGrant, allowedTierSet, nil
}

func mergeMatchedBrainGrant(matched **lattice.ClearanceGrant, allowedTierSet map[int]bool, gr *lattice.ClearanceGrant) {
	if *matched == nil {
		copied := *gr
		*matched = &copied
	} else {
		if gr.Scope.MinEpoch < (*matched).Scope.MinEpoch {
			(*matched).Scope.MinEpoch = gr.Scope.MinEpoch
		}
		if gr.Scope.MaxEpoch > (*matched).Scope.MaxEpoch {
			(*matched).Scope.MaxEpoch = gr.Scope.MaxEpoch
		}
	}
	for _, t := range gr.Scope.AllowedTiers {
		allowedTierSet[t] = true
	}
}

func OpenFragmentWithKeyRing(r store.FragmentRecord, sess *lattice.KeyRingSession, allowedTierSet map[int]bool) ([]byte, bool) {
	if r.Level >= memengine.LockedNoteLevel || r.BorgGroup != "" {
		return nil, false
	}
	var plain []byte
	switch {
	case r.LatticeEpoch == 0 && (r.Public || r.Level == 0):
		if !allowedTierSet[0] {
			return nil, false
		}
		plain = r.Data
		if len(plain) == 0 {
			plain = r.Ciphertext
		}
	case len(r.KeyedMeta) > 0:
		if !allowedTierSet[r.Level] {
			return nil, false
		}
		var env lattice.SealedEnvelope
		if json.Unmarshal(r.KeyedMeta, &env) != nil {
			return nil, false
		}
		if env.Level >= memengine.LockedNoteLevel || !allowedTierSet[env.Level] {
			return nil, false
		}
		opened, ok, err := sess.Open(&env)
		if err != nil || !ok {
			return nil, false
		}
		plain = opened
	default:
		return nil, false
	}
	hdpBytes, err := hex.DecodeString(strings.TrimSpace(r.HDP))
	if err != nil || len(hdpBytes) != 32 || !core.VerifyHDP(plain, r.Provenance, hdpBytes) {
		return nil, false
	}
	return plain, true
}

func SafeImportQuarantineDir(space string) string {
	return "memory/imports/" + reNoteSlugSafe.ReplaceAllString(space, "_")
}

func sortedAccessZoneNames(allowedTierSet map[int]bool) []string {
	zoneSet := make(map[string]bool)
	for t := range allowedTierSet {
		zoneSet[AccessZoneName(t)] = true
	}
	zones := make([]string, 0, len(zoneSet))
	for z := range zoneSet {
		zones = append(zones, z)
	}
	sort.Strings(zones)
	return zones
}

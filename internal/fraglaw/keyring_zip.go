package fraglaw

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

const (
	ScopedBrainZipFormat       = "nektar-brain-pack/v1"
	scopedBrainManifestEntry   = ".nektar/brain-manifest.json"
	maxScopedBrainZipBytes     = 32 << 20
	maxScopedBrainZipEntries   = 2048
	maxScopedBrainSingleNoteSz = 4 << 20
)

var (
	ErrLockedVaultKeyRingForbidden = errors.New("service: Locked Vault secrets (wire >= 80) can never be included in a scoped handoff KeyRing or Memory-Pack .zip")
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

type ScopedBrainZipNoteEntry struct {
	Seq           int64  `json:"seq"`
	ZipPath       string `json:"zipPath"`
	NotePath      string `json:"notePath,omitempty"`
	AccessZone    string `json:"accessZone"`
	WireTier      int    `json:"wireTier"`
	Epoch         uint64 `json:"epoch"`
	ContentSHA256 string `json:"contentSha256"`
	HDP           string `json:"hdp"`
	CreatedAt     int64  `json:"createdAt"`
}

type ScopedBrainZipManifest struct {
	Format                  string                    `json:"format"`
	Space                   string                    `json:"space"`
	ClearanceRoot           string                    `json:"clearanceRoot"`
	MinEpoch                uint64                    `json:"minEpoch"`
	MaxEpoch                uint64                    `json:"maxEpoch"`
	AllowedZones            []string                  `json:"allowedZones"`
	IncludedCount           int                       `json:"includedCount"`
	OmittedLockedOrEpochCnt int                       `json:"omittedLockedOrOutOfEpochCount"`
	Notes                   []ScopedBrainZipNoteEntry `json:"notes"`
	NotesRootHex            string                    `json:"notesRootHex"`
	ExportedAt              int64                     `json:"exportedAt"`
	IssuerPubHex            string                    `json:"issuerPubHex"`
	SignatureHex            string                    `json:"signatureHex"`
	TruthNote               string                    `json:"truthNote"`
}

type ScopedBrainZipVerifyReport struct {
	OK                bool     `json:"ok"`
	Format            string   `json:"format"`
	Space             string   `json:"space"`
	ClearanceRoot     string   `json:"clearanceRoot"`
	MinEpoch          uint64   `json:"minEpoch"`
	MaxEpoch          uint64   `json:"maxEpoch"`
	AllowedZones      []string `json:"allowedZones"`
	VerifiedNotes     int      `json:"verifiedNotes"`
	NotesRootHex      string   `json:"notesRootHex"`
	IssuerPubHex      string   `json:"issuerPubHex"`
	SignatureVerified bool     `json:"signatureVerified"`
	TruthNote         string   `json:"truthNote"`
}

type ScopedBrainImportResult struct {
	OK            bool                        `json:"ok"`
	TargetSpace   string                      `json:"targetSpace"`
	SourceSpace   string                      `json:"sourceSpace"`
	ImportedNotes int                         `json:"importedNotes"`
	QuarantineDir string                      `json:"quarantineDir"`
	Verification  *ScopedBrainZipVerifyReport `json:"verification"`
}

func AccessZoneName(tier int) string {
	switch {
	case tier <= 0:
		return "Public"
	case tier < memengine.LockedNoteLevel:
		return "Working Memory"
	default:
		return "Locked Vault"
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

func ExportScopedBrainZip(ctx context.Context, env Env, space string, kr *lattice.KeyRing) ([]byte, *ScopedBrainZipManifest, error) {
	if env.DB == nil || env.Port == nil || env.Engine == nil {
		return nil, nil, errors.New("service: store unavailable")
	}
	sp := firstNonEmpty(space, memengine.PersonalSpace)
	if kr == nil {
		var err error
		kr, err = IssueScopedBrainKeyRing(ctx, env, ScopedBrainKeyRingInput{Space: sp}, true, "")
		if err != nil {
			return nil, nil, err
		}
	}
	if err := lattice.VerifyKeyRingSignatureAt(kr, "", time.Now().Unix()); err != nil {
		return nil, nil, fmt.Errorf("service: invalid KeyRing: %w", err)
	}
	matchedGrant, allowedTierSet, err := ValidateBrainKeyRingGrant(kr, sp)
	if err != nil {
		return nil, nil, err
	}
	recs, err := env.DB.ListFragments(sp)
	if err != nil {
		return nil, nil, err
	}
	sup := env.Engine.CollectSupersededSeqs(sp)
	sess := lattice.NewKeyRingSession(kr, nil)
	defer sess.Close()

	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	entries, omitted, err := writeKeyRingScopedNotesToZip(zw, recs, sup, sess, allowedTierSet)
	if err != nil {
		return nil, nil, err
	}
	pubHex, err := env.Port.SigningPubKeyHex(ctx)
	if err != nil {
		return nil, nil, err
	}
	man := ScopedBrainZipManifest{
		Format:                  ScopedBrainZipFormat,
		Space:                   sp,
		ClearanceRoot:           kr.ClearanceRoot,
		MinEpoch:                matchedGrant.Scope.MinEpoch,
		MaxEpoch:                matchedGrant.Scope.MaxEpoch,
		AllowedZones:            sortedAccessZoneNames(allowedTierSet),
		IncludedCount:           len(entries),
		OmittedLockedOrEpochCnt: omitted,
		Notes:                   entries,
		NotesRootHex:            computeScopedBrainNotesRoot(entries),
		ExportedAt:              time.Now().Unix(),
		IssuerPubHex:            strings.ToLower(strings.TrimSpace(pubHex)),
		TruthNote:               receipt.TruthNote,
	}
	digest, err := computeScopedBrainSignDigest(man)
	if err != nil {
		return nil, nil, err
	}
	sig, err := env.Port.SignDigest(ctx, digest)
	if err != nil {
		return nil, nil, err
	}
	man.SignatureHex = hex.EncodeToString(sig)
	manBytes, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	mw, err := zw.Create(scopedBrainManifestEntry)
	if err != nil {
		return nil, nil, err
	}
	if _, err := mw.Write(manBytes); err != nil {
		return nil, nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, nil, err
	}
	return zipBuf.Bytes(), &man, nil
}

func VerifyScopedBrainZip(zipBytes []byte, expectedIssuerPubHex string) (*ScopedBrainZipVerifyReport, error) {
	files, err := ReadSafeBrainZipFiles(zipBytes)
	if err != nil {
		return nil, err
	}
	manRaw, ok := files[scopedBrainManifestEntry]
	if !ok {
		return nil, errors.New("verify-brain-zip: missing .nektar/brain-manifest.json")
	}
	var man ScopedBrainZipManifest
	if err := json.Unmarshal(manRaw, &man); err != nil {
		return nil, fmt.Errorf("verify-brain-zip: malformed manifest: %w", err)
	}
	if man.Format != ScopedBrainZipFormat || strings.TrimSpace(man.TruthNote) == "" {
		return nil, errors.New("verify-brain-zip: invalid format or missing TruthNote")
	}
	if exp := strings.ToLower(strings.TrimSpace(expectedIssuerPubHex)); exp != "" && !strings.EqualFold(exp, man.IssuerPubHex) {
		return nil, fmt.Errorf("verify-brain-zip: issuer pubkey mismatch (got %s, want %s)", man.IssuerPubHex, exp)
	}
	allowedZoneSet := make(map[string]bool, len(man.AllowedZones))
	for _, z := range man.AllowedZones {
		allowedZoneSet[z] = true
	}
	seenZipPaths := make(map[string]bool, len(man.Notes))
	for _, n := range man.Notes {
		if n.WireTier >= memengine.LockedNoteLevel {
			return nil, ErrLockedVaultKeyRingForbidden
		}
		if len(allowedZoneSet) > 0 && !allowedZoneSet[AccessZoneName(n.WireTier)] {
			return nil, fmt.Errorf("verify-brain-zip: note seq %d zone %q not in manifest allowedZones", n.Seq, AccessZoneName(n.WireTier))
		}
		if seenZipPaths[n.ZipPath] {
			return nil, fmt.Errorf("verify-brain-zip: duplicate zipPath %q", n.ZipPath)
		}
		seenZipPaths[n.ZipPath] = true
		if n.Epoch > 0 && (n.Epoch < man.MinEpoch || n.Epoch > man.MaxEpoch) {
			return nil, fmt.Errorf("verify-brain-zip: note seq %d epoch %d outside KeyRing window [%d..%d]", n.Seq, n.Epoch, man.MinEpoch, man.MaxEpoch)
		}
		if len(strings.TrimSpace(n.HDP)) != 64 {
			return nil, fmt.Errorf("verify-brain-zip: fragment seq %d missing valid 64-hex HDP", n.Seq)
		}
		if _, hErr := hex.DecodeString(strings.TrimSpace(n.HDP)); hErr != nil {
			return nil, fmt.Errorf("verify-brain-zip: fragment seq %d invalid HDP hex: %w", n.Seq, hErr)
		}
		rawNote, exists := files[n.ZipPath]
		if !exists {
			return nil, fmt.Errorf("verify-brain-zip: missing note payload %q", n.ZipPath)
		}
		sum := sha256.Sum256(rawNote)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), n.ContentSHA256) {
			return nil, fmt.Errorf("verify-brain-zip: SHA-256 mismatch on %q", n.ZipPath)
		}
	}
	if wantRoot := computeScopedBrainNotesRoot(man.Notes); !strings.EqualFold(wantRoot, man.NotesRootHex) {
		return nil, errors.New("verify-brain-zip: notesRootHex mismatch")
	}
	digest, err := computeScopedBrainSignDigest(man)
	if err != nil {
		return nil, err
	}
	if err := core.FastVerifyStrictHex(strings.ToLower(man.IssuerPubHex), strings.ToLower(man.SignatureHex), digest); err != nil {
		return nil, fmt.Errorf("verify-brain-zip: ECDSA signature invalid: %w", err)
	}
	return &ScopedBrainZipVerifyReport{
		OK:                true,
		Format:            man.Format,
		Space:             man.Space,
		ClearanceRoot:     man.ClearanceRoot,
		MinEpoch:          man.MinEpoch,
		MaxEpoch:          man.MaxEpoch,
		AllowedZones:      man.AllowedZones,
		VerifiedNotes:     len(man.Notes),
		NotesRootHex:      man.NotesRootHex,
		IssuerPubHex:      man.IssuerPubHex,
		SignatureVerified: true,
		TruthNote:         man.TruthNote,
	}, nil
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
		var env lattice.SealedEnvelope
		if json.Unmarshal(r.KeyedMeta, &env) != nil {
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

func ReadSafeBrainZipFiles(zipBytes []byte) (map[string][]byte, error) {
	if len(zipBytes) == 0 || len(zipBytes) > maxScopedBrainZipBytes {
		return nil, errors.New("verify-brain-zip: empty or oversized .zip archive")
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, fmt.Errorf("verify-brain-zip: open zip: %w", err)
	}
	if len(zr.File) > maxScopedBrainZipEntries {
		return nil, errors.New("verify-brain-zip: too many zip entries")
	}
	files := make(map[string][]byte, len(zr.File))
	var totalBytes int64
	for _, f := range zr.File {
		clean := path.Clean(f.Name)
		if clean == "." || strings.HasPrefix(clean, "..") || strings.HasPrefix(clean, "/") || strings.Contains(f.Name, "\\") {
			return nil, fmt.Errorf("verify-brain-zip: unsafe zip entry path %q", f.Name)
		}
		rc, oErr := f.Open()
		if oErr != nil {
			return nil, oErr
		}
		raw, rErr := io.ReadAll(io.LimitReader(rc, maxScopedBrainSingleNoteSz+1))
		_ = rc.Close()
		if rErr != nil || len(raw) > maxScopedBrainSingleNoteSz {
			return nil, fmt.Errorf("verify-brain-zip: invalid or oversized entry %q", clean)
		}
		totalBytes += int64(len(raw))
		if totalBytes > maxScopedBrainZipBytes {
			return nil, errors.New("verify-brain-zip: decompressed payload exceeds 32 MiB cap")
		}
		files[clean] = raw
	}
	return files, nil
}

func SafeImportQuarantineDir(space string) string {
	return "memory/imports/" + reNoteSlugSafe.ReplaceAllString(space, "_")
}

func ParseManifestFromFiles(files map[string][]byte) ScopedBrainZipManifest {
	var man ScopedBrainZipManifest
	_ = json.Unmarshal(files[scopedBrainManifestEntry], &man)
	return man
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

func computeScopedBrainNotesRoot(notes []ScopedBrainZipNoteEntry) string {
	var buf bytes.Buffer
	for _, n := range notes {
		fmt.Fprintf(&buf, "%d|%s|%d|%d|%s|%s\n", n.Seq, n.ZipPath, n.WireTier, n.Epoch, n.ContentSHA256, n.HDP)
	}
	sum := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(sum[:])
}

func computeScopedBrainSignDigest(m ScopedBrainZipManifest) ([]byte, error) {
	cp := m
	cp.SignatureHex = ""
	canon, err := core.CanonicalJSON(cp)
	if err != nil {
		return nil, err
	}
	return core.DSHA256(core.Concat([]byte("nektar-brain-pack-v1\x00"), canon)), nil
}

func writeKeyRingScopedNotesToZip(zw *zip.Writer, recs []store.FragmentRecord, sup map[int64]int64, sess *lattice.KeyRingSession, allowedTierSet map[int]bool) ([]ScopedBrainZipNoteEntry, int, error) {
	var entries []ScopedBrainZipNoteEntry
	omitted := 0
	for _, r := range recs {
		if r.Forgotten || r.Class == "retraction" || sup[r.Seq] > 0 {
			continue
		}
		plain, ok := OpenFragmentWithKeyRing(r, sess, allowedTierSet)
		if !ok {
			omitted++
			continue
		}
		slug := "note"
		if base := strings.TrimSpace(path.Base(r.Path)); base != "" && base != "." && base != "/" {
			slug = strings.TrimSuffix(reNoteSlugSafe.ReplaceAllString(base, "_"), ".md")
		}
		zipEntryPath := fmt.Sprintf("notes/%06d-%s.md", r.Seq, slug)
		fw, err := zw.Create(zipEntryPath)
		if err != nil {
			return nil, 0, err
		}
		if _, err := fw.Write(plain); err != nil {
			return nil, 0, err
		}
		sum := sha256.Sum256(plain)
		entries = append(entries, ScopedBrainZipNoteEntry{
			Seq: r.Seq, ZipPath: zipEntryPath, NotePath: r.Path, AccessZone: AccessZoneName(r.Level),
			WireTier: r.Level, Epoch: r.LatticeEpoch, ContentSHA256: hex.EncodeToString(sum[:]), HDP: r.HDP, CreatedAt: r.CreatedAt,
		})
	}
	return entries, omitted, nil
}

package doors

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/baum-ai/goredact"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/merkle"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-core/sysutil"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

const (
	// DoorStaleSeconds flags doors unverified for > 90 days as physically stale (Mem-Forever §3.0).
	DoorStaleSeconds = 90 * 24 * 3600
	doorOTPDomainV1  = "nektar:door-otp:v1"
)

// ErrPlaintextSecretRefused is returned fail-closed when a Git push includes env/ledger.env or raw secrets.
var ErrPlaintextSecretRefused = errors.New("doors: plaintext secret file refused fail-closed")

// ErrDeviceRevokedOrUnauthorized is returned when an unenrolled or SMT-revoked device tries to unlock a door.
var ErrDeviceRevokedOrUnauthorized = errors.New("doors: device key is revoked or not admitted to borg hall")

// ErrJudgeRequiredForDoorUnlock is returned fail-closed when UnlockDoorGoverned runs without a live Rules (:18420).
var ErrJudgeRequiredForDoorUnlock = errors.New("doors: Rules (:18420) is required for governed door unlock (fail-closed)")

// DoorEntry is the secret-free metadata stored for a bsecret:// door.
type DoorEntry struct {
	Name           string   `json:"name"`
	Vault          string   `json:"vault"`
	URI            string   `json:"uri"`
	Version        uint64   `json:"version"`
	Epoch          uint64   `json:"epoch,omitempty"`
	ContentID      string   `json:"contentId"`
	Door           string   `json:"door,omitempty"`
	Kind           string   `json:"kind,omitempty"`
	Scope          []string `json:"scope,omitempty"`
	Top            bool     `json:"top"`
	GrantMode      string   `json:"grantMode,omitempty"` // standing | once
	VerifyCmd      string   `json:"verifyCmd,omitempty"` // operator terminal only; NEVER exposed as an agent tool
	LastVerifiedAt int64    `json:"lastVerifiedAt,omitempty"`
	Stale          bool     `json:"stale"`
	RecoverHint    string   `json:"recoverHint,omitempty"`
	Why            string   `json:"why,omitempty"`
	UpdatedAt      int64    `json:"updatedAt"`
}

// AddDoorInput configures sealing a single named secret into `bsecret://` with rich Mem-Forever v3.4 metadata.
type AddDoorInput struct {
	Vault       string   `json:"vault"`
	Name        string   `json:"name"`
	Value       []byte   `json:"-"`
	Door        string   `json:"door"`
	Kind        string   `json:"kind"`
	Scope       []string `json:"scope,omitempty"`
	Top         bool     `json:"top,omitempty"`
	GrantMode   string   `json:"grantMode,omitempty"`
	VerifyCmd   string   `json:"verifyCmd,omitempty"`
	RecoverHint string   `json:"recoverHint,omitempty"`
	Why         string   `json:"why,omitempty"`
}

// DeviceRecord tracks one BRC-100 machine key enrolled in (or revoked from) a personal borg doors hall.
type DeviceRecord struct {
	PubHex    string `json:"pubHex"`
	Label     string `json:"label,omitempty"`
	Active    bool   `json:"active"`
	Epoch     uint64 `json:"epoch"`
	UpdatedAt int64  `json:"updatedAt"`
}

// HallState persists the local borg doors hall membership, epoch, and 256-bit revocation root.
type HallState struct {
	Vault             string                  `json:"vault"`
	Hall              string                  `json:"hall"`
	Epoch             uint64                  `json:"epoch"`
	RevocationSMTRoot string                  `json:"revocationSmtRoot"`
	Devices           map[string]DeviceRecord `json:"devices"`
	Doors             map[string]DoorEntry    `json:"doors"`
}

// ImportReport summarizes an `env/ledger.env` -> `bsecret://` + `borg` upgrade pass.
type ImportReport struct {
	Vault             string      `json:"vault"`
	Hall              string      `json:"hall"`
	ImportedCount     int         `json:"importedCount"`
	Doors             []DoorEntry `json:"doors"`
	OwnerDevicePubHex string      `json:"ownerDevicePubHex"`
	RevocationSMTRoot string      `json:"revocationSmtRoot"`
}

// IsForbiddenSecretPath identifies Mem-Forever / agent credential paths that MUST NEVER enter plaintext Git/memrepo.
func IsForbiddenSecretPath(relPath string) bool {
	p := strings.ToLower(strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(relPath)), "./"))
	if p == "env/ledger.env" || strings.HasPrefix(p, "env/") && strings.HasSuffix(p, ".env") {
		return true
	}
	base := filepath.Base(p)
	if base == ".env" || strings.HasSuffix(base, ".identity.json") || strings.HasSuffix(base, ".cred.json") {
		return true
	}
	return false
}

var (
	doorRedactOnce sync.Once
	doorRedactEng  *goredact.Engine
)

func sharedDoorRedactEngine() *goredact.Engine {
	doorRedactOnce.Do(func() {
		if eng, err := goredact.New(goredact.Config{Profile: goredact.ProfileBalanced}); err == nil {
			doorRedactEng = eng
		}
	})
	return doorRedactEng
}

// CheckPushSecretSafety enforces RFC-007 fail-closed secret scrubbing on every pushed file.
// Markdown files containing explicit `> [!LOCK]` / `> [!ONLY-ME]` blocks are allowed because mdsync
// atomically siphons those blocks to CLKA Level 80 ciphertext before persisting.
func CheckPushSecretSafety(relPath string, content []byte) error {
	if IsForbiddenSecretPath(relPath) {
		return fmt.Errorf("%w: %q cannot be pushed in plaintext — upgrade it once with `nektar-memory doors import %s` (seals into bsecret:// + borg)",
			ErrPlaintextSecretRefused, relPath, relPath)
	}
	// Strip > [!LOCK] / > [!ONLY-ME] callout lines before scanning so intentionally locked Markdown blocks pass through to CLKA L80 siphoning.
	cleaned := stripLockCalloutsForScan(string(content))
	detected := make(map[string]bool)
	for _, k := range DetectHarvestableSecretKinds(cleaned) {
		detected[k] = true
	}
	if eng := sharedDoorRedactEngine(); eng != nil {
		var dst bytes.Buffer
		if stats, err := eng.Redact(context.Background(), &dst, strings.NewReader(cleaned)); err == nil && stats.Findings > 0 {
			for rID := range stats.ByRule {
				detected[rID] = true
			}
		}
	}
	if len(detected) > 0 {
		kinds := make([]string, 0, len(detected))
		for k := range detected {
			kinds = append(kinds, k)
		}
		sort.Strings(kinds)
		return fmt.Errorf("%w: detected unencrypted secret(s) (%s) in %q — run `nektar-memory doors harvest` to auto-vault into bsecret:// + {{DOOR}} tokens (or wrap in `> [!LOCK]`)",
			ErrPlaintextSecretRefused, strings.Join(kinds, ", "), relPath)
	}
	return nil
}

func stripLockCalloutsForScan(text string) string {
	return memindex.StripInlineLockedCallouts(text)
}

// ParseLedgerEnv parses Mem-Forever `env/ledger.env` (KEY=VALUE lines; decodes optional base64: values).
func ParseLedgerEnv(raw []byte) (map[string][]byte, error) {
	out := make(map[string][]byte)
	sc := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		if key == "" {
			continue
		}
		valStr := strings.TrimSpace(v)
		if len(valStr) >= 2 && ((valStr[0] == '"' && valStr[len(valStr)-1] == '"') || (valStr[0] == '\'' && valStr[len(valStr)-1] == '\'')) {
			valStr = valStr[1 : len(valStr)-1]
		}
		if b64, isB64 := strings.CutPrefix(valStr, "base64:"); isB64 {
			if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64)); err == nil {
				out[key] = decoded
				continue
			}
		}
		out[key] = []byte(valStr)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("doors: no KEY=VALUE entries found in ledger.env")
	}
	return out, nil
}

var doorsHallMu sync.Mutex

// Manager coordinates bsecret:// vault records and personal borg device halls inside nektar-memory.
type Manager struct {
	db     *store.DB
	port   *chain.Port
	groups *bstack.GroupRegistry
}

// NewManager creates a cryptographic doors Manager backed by nektar-core's store, BRC-100 wallet, and borg registry.
func NewManager(db *store.DB, port *chain.Port, groups *bstack.GroupRegistry) *Manager {
	if groups == nil {
		groups = bstack.NewGroupRegistry()
	}
	return &Manager{db: db, port: port, groups: groups}
}

func normVaultName(vault string) string {
	v := strings.ToLower(strings.TrimSpace(vault))
	if v == "" {
		return "brain"
	}
	return v
}

const doorsHallShard = "__revocations__"

func (m *Manager) loadHall(vault string) *HallState {
	v := normVaultName(vault)
	st := &HallState{
		Vault:   v,
		Hall:    bstack.NormalizeBorgHall("doors_" + v),
		Epoch:   1,
		Devices: make(map[string]DeviceRecord),
		Doors:   make(map[string]DoorEntry),
	}
	if frags, err := m.db.ListFragments(doorsHallShard); err == nil {
		for i := len(frags) - 1; i >= 0; i-- {
			f := frags[i]
			if f.Forgotten || f.Class != "doors-hall" || len(f.Data) == 0 {
				continue
			}
			var cand HallState
			if json.Unmarshal(f.Data, &cand) == nil && normVaultName(cand.Vault) == v {
				st = &cand
				break
			}
		}
	}
	if st.Devices == nil {
		st.Devices = make(map[string]DeviceRecord)
	}
	if st.Doors == nil {
		st.Doors = make(map[string]DoorEntry)
	}
	if ownerPub := strings.ToLower(strings.TrimSpace(m.port.IdentityPubHex())); ownerPub != "" {
		if _, exists := st.Devices[ownerPub]; !exists {
			st.Devices[ownerPub] = DeviceRecord{
				PubHex:    ownerPub,
				Label:     "local-owner",
				Active:    true,
				Epoch:     st.Epoch,
				UpdatedAt: time.Now().Unix(),
			}
		}
	}
	st.RevocationSMTRoot = computeDeviceRevocationRoot(st)
	now := time.Now().Unix()
	for k, de := range st.Doors {
		if core.IsTopDoorKind(de.Kind) {
			de.Top = true
		}
		if de.Top && de.GrantMode == "" {
			de.GrantMode = "once"
		} else if de.GrantMode == "" {
			de.GrantMode = "standing"
		}
		de.Stale = de.LastVerifiedAt <= 0 || (now-de.LastVerifiedAt) > DoorStaleSeconds
		st.Doors[k] = de
	}
	return st
}

func (m *Manager) saveHall(st *HallState) error {
	if m == nil || m.db == nil || m.port == nil {
		return errors.New("doors: manager db and wallet port required to sign hall state")
	}
	st.RevocationSMTRoot = computeDeviceRevocationRoot(st)
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	nowUnix := time.Now().Unix()
	signPubHex, pkErr := m.port.SigningPubKeyHex(context.Background())
	if pkErr != nil {
		return fmt.Errorf("doors: resolve signing pubkey for hall state: %w", pkErr)
	}
	prov := core.Provenance{Source: "doors:hall", Time: nowUnix, SignerPub: strings.ToLower(strings.TrimSpace(signPubHex))}
	sig, sErr := m.port.SignDigest(context.Background(), core.ProvenanceDigest(b, prov))
	if sErr != nil {
		return fmt.Errorf("doors: sign hall state: %w", sErr)
	}
	prov.Signature = sig
	provBytes, pErr := core.SerializeProvenanceChecked(prov)
	if pErr != nil {
		return pErr
	}
	hdp := core.ComputeHDPV2(b, prov)
	leaf := core.ComputeLeaf(core.Fragment{Data: b, Provenance: prov, HDP: hdp, RecordClass: core.RecordClassFragment, Level: 0})
	_, _, err = m.db.AppendFragment(store.FragmentRecord{
		Shard: doorsHallShard, HDP: core.ToHex(hdp), Leaf: core.ToHex(leaf),
		Data: b, Provenance: provBytes, Level: 0, Class: "doors-hall",
		RecordClass: core.RecordClassFragment, CreatedAt: nowUnix, BatchN: -1, LeafIndex: -1,
	})
	return err
}

func computeDeviceRevocationRoot(st *HallState) string {
	smt := merkle.NewSparseMerkleTree()
	if st != nil {
		for pub, rec := range st.Devices {
			if rec.Active {
				continue
			}
			key := sha256.Sum256([]byte("nektar:doors:device:v1|" + strings.ToLower(strings.TrimSpace(st.Hall)) + "|" + strings.ToLower(strings.TrimSpace(pub))))
			val := sha256.Sum256(fmt.Appendf(nil, "revoked:%d", rec.Epoch))
			smt.Update(key, val)
		}
	}
	root := smt.Root()
	return hex.EncodeToString(root[:])
}

// ImportLedgerEnv upgrades a Mem-Forever env/ledger.env file into ciphertext-only bsecret:// records.
func (m *Manager) ImportLedgerEnv(ctx context.Context, vault string, raw []byte) (*ImportReport, error) {
	if m == nil || m.db == nil || m.port == nil {
		return nil, errors.New("doors: manager not initialized")
	}
	entries, err := ParseLedgerEnv(raw)
	if err != nil {
		return nil, err
	}
	orgPubHex := strings.ToLower(strings.TrimSpace(m.port.IdentityPubHex()))
	orgPub, err := hex.DecodeString(orgPubHex)
	if err != nil || len(orgPub) != 33 {
		return nil, errors.New("doors: invalid owner identity pubkey")
	}
	w := m.port.WalletInterface()
	if w == nil {
		return nil, errors.New("doors: BRC-100 wallet interface unavailable")
	}

	doorsHallMu.Lock()
	defer doorsHallMu.Unlock()
	st := m.loadHall(vault)
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	now := time.Now().Unix()
	effEpoch := max(st.Epoch, uint64(1))
	imported := make([]DoorEntry, 0, len(keys))
	for _, k := range keys {
		val := entries[k]
		rec, sErr := bstack.PutBsecretVaultSecretAtEpoch(ctx, bstack.PutBsecretEpochInput{
			KV: m.db, OwnerWallet: w, OrgPub: orgPub,
			VaultName: st.Vault, SecretName: k, Epoch: effEpoch, Value: val,
		})
		core.ZeroBytes(val)
		if sErr != nil {
			return nil, fmt.Errorf("doors: seal %q into bsecret://%s/%s: %w", k, st.Vault, k, sErr)
		}
		cid, _ := rec.ContentID()
		de := DoorEntry{
			Name:      k,
			Vault:     st.Vault,
			URI:       fmt.Sprintf("bsecret://%s/%s", st.Vault, k),
			Version:   rec.Version,
			Epoch:     effEpoch,
			ContentID: hex.EncodeToString(cid[:]),
			Kind:      "token",
			GrantMode: "standing",
			Stale:     true,
			UpdatedAt: now,
		}
		st.Doors[k] = de
		imported = append(imported, de)
	}
	if err := m.saveHall(st); err != nil {
		return nil, err
	}
	for _, de := range imported {
		_ = memindex.RecordVaultAuditDB(ctx, m.db, memindex.VaultAuditEntry{
			Event:       "door_sealed",
			Actor:       "owner",
			Space:       st.Vault,
			Target:      de.URI,
			Outcome:     "imported_env",
			Fingerprint: de.ContentID,
		})
	}
	return &ImportReport{
		Vault:             st.Vault,
		Hall:              st.Hall,
		ImportedCount:     len(imported),
		Doors:             imported,
		OwnerDevicePubHex: orgPubHex,
		RevocationSMTRoot: st.RevocationSMTRoot,
	}, nil
}

// EnrollDevice admits a machine's compressed 66-hex BRC-100 pubkey into the personal borg doors hall.
func (m *Manager) EnrollDevice(vault, devicePubHex, label string) (*HallState, error) {
	pub := strings.ToLower(strings.TrimSpace(devicePubHex))
	if _, _, err := core.ParseStrictCompressedPubKey(pub); err != nil {
		return nil, fmt.Errorf("doors: invalid device pubkey: %w", err)
	}
	doorsHallMu.Lock()
	defer doorsHallMu.Unlock()
	st := m.loadHall(vault)
	st.Devices[pub] = DeviceRecord{
		PubHex:    pub,
		Label:     strings.TrimSpace(label),
		Active:    true,
		Epoch:     st.Epoch,
		UpdatedAt: time.Now().Unix(),
	}
	if err := m.saveHall(st); err != nil {
		return nil, err
	}
	return st, nil
}

// RevokeDevice revokes a lost or compromised device key, updates RevocationSMTRoot, and rotates the hall epoch.
func (m *Manager) RevokeDevice(vault, devicePubHex string) (*HallState, error) {
	pub := strings.ToLower(strings.TrimSpace(devicePubHex))
	if _, _, err := core.ParseStrictCompressedPubKey(pub); err != nil {
		return nil, fmt.Errorf("doors: invalid device pubkey: %w", err)
	}
	doorsHallMu.Lock()
	defer doorsHallMu.Unlock()
	st := m.loadHall(vault)
	st.Epoch++
	rec := st.Devices[pub]
	rec.PubHex = pub
	rec.Active = false
	rec.Epoch = st.Epoch
	rec.UpdatedAt = time.Now().Unix()
	st.Devices[pub] = rec
	if err := m.rotateHallDoorsToEpochLocked(context.Background(), st); err != nil {
		return nil, err
	}
	if err := m.saveHall(st); err != nil {
		return nil, err
	}
	_ = memindex.RecordVaultAuditDB(context.Background(), m.db, memindex.VaultAuditEntry{
		Event:   "hall_device_revoked",
		Actor:   "owner",
		Space:   st.Vault,
		Target:  pub,
		Outcome: "epoch_rotated",
	})
	return st, nil
}

func (m *Manager) rotateHallDoorsToEpochLocked(ctx context.Context, st *HallState) error {
	if m == nil || m.db == nil || m.port == nil || st == nil || len(st.Doors) == 0 {
		return nil
	}
	w := m.port.WalletInterface()
	orgPub, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(m.port.IdentityPubHex())))
	if w == nil || err != nil || len(orgPub) != 33 {
		return errors.New("doors: owner BRC-100 wallet required to rotate door ciphertext on device revocation")
	}
	names := make([]string, 0, len(st.Doors))
	for k := range st.Doors {
		names = append(names, k)
	}
	sort.Strings(names)
	hc := sysutil.SafeHTTPClientForNetwork("", 5*time.Second)
	now := time.Now().Unix()
	for _, k := range names {
		de := st.Doors[k]
		plain, uErr := bstack.ResolveBsecretURIAtEpoch(ctx, m.db, w, hc, de.URI, 0)
		if uErr != nil {
			return fmt.Errorf("doors: unseal %q for epoch %d rotation: %w", k, st.Epoch, uErr)
		}
		newRec, sErr := bstack.PutBsecretVaultSecretAtEpoch(ctx, bstack.PutBsecretEpochInput{
			KV: m.db, OwnerWallet: w, OrgPub: orgPub,
			VaultName: st.Vault, SecretName: k, Epoch: st.Epoch, Value: plain,
		})
		core.ZeroBytes(plain)
		if sErr != nil {
			return fmt.Errorf("doors: re-seal %q at epoch %d: %w", k, st.Epoch, sErr)
		}
		cid, _ := newRec.ContentID()
		de.Version = newRec.Version
		de.Epoch = st.Epoch
		de.ContentID = hex.EncodeToString(cid[:])
		de.UpdatedAt = now
		st.Doors[k] = de
	}
	return nil
}

// UnlockDoor resolves a bsecret:// door strictly in RAM after verifying callerPubHex is an active,
// non-revoked member of the personal borg doors hall.
func (m *Manager) UnlockDoor(ctx context.Context, vault, doorName, callerPubHex string) ([]byte, *DoorEntry, error) {
	de, st, _, err := m.VerifyMemberAndLookup(vault, doorName, callerPubHex)
	if err != nil {
		_ = memindex.RecordVaultAuditDB(ctx, m.db, memindex.VaultAuditEntry{
			Event:   "door_unlock",
			Actor:   callerPubHex,
			Space:   normVaultName(vault),
			Target:  core.NormalizeDoorIdentifier(doorName),
			Outcome: "denied_hall_membership",
		})
		return nil, nil, err
	}
	minEpoch := uint64(1)
	if st != nil && st.Epoch > 1 {
		minEpoch = st.Epoch
	}
	hc := sysutil.SafeHTTPClientForNetwork("", 5*time.Second)
	val, err := bstack.ResolveBsecretURIAtEpoch(ctx, m.db, m.port.WalletInterface(), hc, de.URI, minEpoch)
	if err != nil {
		return nil, nil, err
	}
	_ = memindex.RecordVaultAuditDB(ctx, m.db, memindex.VaultAuditEntry{
		Event:       "door_unlock",
		Actor:       callerPubHex,
		Space:       de.Vault,
		Target:      de.URI,
		Outcome:     "ok",
		Fingerprint: de.ContentID,
	})
	return val, de, nil
}

// Status returns the secret-free hall summary (doors, enrolled/revoked devices, epoch, revocation root).
func (m *Manager) Status(vault string) *HallState {
	return m.loadHall(vault)
}

// AddDoor seals a single secret into `bsecret://<vault>/<NAME>` and persists rich Just-in-Time / Top-Door metadata.
func (m *Manager) AddDoor(ctx context.Context, in AddDoorInput) (*DoorEntry, error) {
	if m == nil || m.db == nil || m.port == nil {
		return nil, errors.New("doors: manager not initialized")
	}
	name := core.NormalizeDoorIdentifier(in.Name)
	if name == "" {
		return nil, errors.New("doors: valid door name is required")
	}
	if len(in.Value) == 0 {
		return nil, errors.New("doors: secret value is required")
	}
	orgPubHex := strings.ToLower(strings.TrimSpace(m.port.IdentityPubHex()))
	orgPub, err := hex.DecodeString(orgPubHex)
	if err != nil || len(orgPub) != 33 {
		return nil, errors.New("doors: invalid owner identity pubkey")
	}
	w := m.port.WalletInterface()
	if w == nil {
		return nil, errors.New("doors: BRC-100 wallet interface unavailable")
	}
	doorsHallMu.Lock()
	defer doorsHallMu.Unlock()
	st := m.loadHall(in.Vault)
	effEpoch := max(st.Epoch, uint64(1))
	valCopy := append([]byte(nil), in.Value...)
	rec, sErr := bstack.PutBsecretVaultSecretAtEpoch(ctx, bstack.PutBsecretEpochInput{
		KV: m.db, OwnerWallet: w, OrgPub: orgPub,
		VaultName: st.Vault, SecretName: name, Epoch: effEpoch, Value: valCopy,
	})
	core.ZeroBytes(valCopy)
	if sErr != nil {
		return nil, fmt.Errorf("doors: seal %q into bsecret://%s/%s: %w", name, st.Vault, name, sErr)
	}
	cid, _ := rec.ContentID()
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if kind == "" {
		kind = "token"
	}
	isTop := in.Top || core.IsTopDoorKind(kind)
	grantMode := strings.ToLower(strings.TrimSpace(in.GrantMode))
	if isTop || grantMode == "once" {
		grantMode = "once"
	} else {
		grantMode = "standing"
	}
	scopes := core.SplitScopeTags(strings.Join(in.Scope, ","))
	now := time.Now().Unix()
	de := DoorEntry{
		Name:        name,
		Vault:       st.Vault,
		URI:         fmt.Sprintf("bsecret://%s/%s", st.Vault, name),
		Version:     rec.Version,
		Epoch:       effEpoch,
		ContentID:   hex.EncodeToString(cid[:]),
		Door:        strings.TrimSpace(in.Door),
		Kind:        kind,
		Scope:       scopes,
		Top:         isTop,
		GrantMode:   grantMode,
		VerifyCmd:   strings.TrimSpace(in.VerifyCmd),
		Stale:       true,
		RecoverHint: strings.TrimSpace(in.RecoverHint),
		Why:         strings.TrimSpace(in.Why),
		UpdatedAt:   now,
	}
	st.Doors[name] = de
	if err := m.saveHall(st); err != nil {
		return nil, err
	}
	_ = memindex.RecordVaultAuditDB(ctx, m.db, memindex.VaultAuditEntry{
		Event:       "door_sealed",
		Actor:       "owner",
		Space:       st.Vault,
		Target:      de.URI,
		Outcome:     "ok",
		Fingerprint: de.ContentID,
	})
	return &de, nil
}

// VerifyMemberAndLookup checks active `borg` device membership + 256-bit SMT non-revocation and returns
// the secret-free `DoorEntry` + `HallState` BEFORE contacting the Rules (zero secret decryption yet!).
func (m *Manager) VerifyMemberAndLookup(vault, doorName, callerPubHex string) (*DoorEntry, *HallState, string, error) {
	doorsHallMu.Lock()
	defer doorsHallMu.Unlock()
	st := m.loadHall(vault)
	pub := strings.ToLower(strings.TrimSpace(callerPubHex))
	if pub == "" {
		pub = strings.ToLower(strings.TrimSpace(m.port.IdentityPubHex()))
	}
	dev, ok := st.Devices[pub]
	if !ok || !dev.Active {
		return nil, st, pub, fmt.Errorf("%w: %s (hall=%s epoch=%d smtRoot=%s)",
			ErrDeviceRevokedOrUnauthorized, pub, st.Hall, st.Epoch, st.RevocationSMTRoot)
	}
	normName := core.NormalizeDoorIdentifier(doorName)
	de, exists := st.Doors[normName]
	if !exists {
		de, exists = st.Doors[strings.TrimSpace(doorName)]
	}
	if !exists {
		return nil, st, pub, fmt.Errorf("doors: unknown door %q in vault %q", doorName, st.Vault)
	}
	return &de, st, pub, nil
}

// RecordDoorVerified updates LastVerifiedAt for doorName after an operator terminal health check exits 0.
func (m *Manager) RecordDoorVerified(vault, doorName string, verifiedAtUnix int64) error {
	doorsHallMu.Lock()
	defer doorsHallMu.Unlock()
	st := m.loadHall(vault)
	normName := core.NormalizeDoorIdentifier(doorName)
	de, ok := st.Doors[normName]
	if !ok {
		de, ok = st.Doors[strings.TrimSpace(doorName)]
		normName = strings.TrimSpace(doorName)
	}
	if !ok {
		return fmt.Errorf("doors: unknown door %q", doorName)
	}
	de.LastVerifiedAt = verifiedAtUnix
	de.Stale = false
	st.Doors[normName] = de
	return m.saveHall(st)
}

// IssueOwnerOTPTicket signs a single-use, time-bounded `nktotp1.<expires>.<nonce>.<sigHex>` Owner OTP ticket
// for a crown-jewel Top Door using the node's BRC-100 provenance key (`Protocol: "nektar provenance"`).
func (m *Manager) IssueOwnerOTPTicket(ctx context.Context, space, vault, doorName string, ttl time.Duration, nonceHex string) (string, int64, error) {
	if m == nil || m.port == nil {
		return "", 0, errors.New("doors: BRC-100 port unavailable for OTP signing")
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	expUnix := time.Now().Add(ttl).Unix()
	sp := strings.ToLower(strings.TrimSpace(space))
	if sp == "" {
		sp = normVaultName(vault)
	}
	vt := normVaultName(vault)
	ident := core.NormalizeDoorIdentifier(doorName)
	if ident == "" {
		return "", 0, errors.New("doors: valid door name required for OTP")
	}
	digest := sha256.Sum256(core.Concat(
		[]byte(doorOTPDomainV1),
		core.Field([]byte(sp)),
		core.Field([]byte(vt)),
		core.Field([]byte(ident)),
		core.Field([]byte(strings.TrimSpace(nonceHex))),
		core.U64LE(uint64(expUnix)), // #nosec G115 -- positive unix expiry
	))
	sigDER, err := m.port.SignDigest(ctx, digest[:])
	if err != nil {
		return "", 0, err
	}
	return fmt.Sprintf("nktotp1.%d.%s.%s", expUnix, nonceHex, strings.ToLower(hex.EncodeToString(sigDER))), expUnix, nil
}

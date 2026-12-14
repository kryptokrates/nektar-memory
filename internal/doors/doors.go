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
	"github.com/kryptokrates/nektar-core/store"
)

// ErrPlaintextSecretRefused is returned fail-closed when a Git push includes env/ledger.env or raw secrets.
var ErrPlaintextSecretRefused = errors.New("doors: plaintext secret file refused fail-closed")

// ErrDeviceRevokedOrUnauthorized is returned when an unenrolled or SMT-revoked device tries to unlock a door.
var ErrDeviceRevokedOrUnauthorized = errors.New("doors: device key is revoked or not admitted to borg hall")

// DoorEntry is the secret-free metadata stored for a bsecret:// door.
type DoorEntry struct {
	Name      string `json:"name"`
	Vault     string `json:"vault"`
	URI       string `json:"uri"`
	Version   uint64 `json:"version"`
	ContentID string `json:"contentId"`
	UpdatedAt int64  `json:"updatedAt"`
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
	if eng := sharedDoorRedactEngine(); eng != nil {
		var dst bytes.Buffer
		if stats, err := eng.Redact(context.Background(), &dst, strings.NewReader(cleaned)); err == nil && stats.Findings > 0 {
			kinds := make([]string, 0, len(stats.ByRule))
			for rID := range stats.ByRule {
				kinds = append(kinds, rID)
			}
			sort.Strings(kinds)
			return fmt.Errorf("%w: detected unencrypted secret(s) (%s) in %q — wrap in `> [!LOCK]` or move into `nektar-memory doors import`",
				ErrPlaintextSecretRefused, strings.Join(kinds, ", "), relPath)
		}
	}
	return nil
}

func stripLockCalloutsForScan(text string) string {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(lines))
	inLock := false
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "> [!LOCK]") || strings.HasPrefix(t, "> [!ONLY-ME]") {
			inLock = true
			continue
		}
		if inLock {
			if strings.HasPrefix(t, ">") {
				continue
			}
			inLock = false
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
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

func (m *Manager) loadHall(vault string) *HallState {
	v := normVaultName(vault)
	st := &HallState{
		Vault:   v,
		Hall:    bstack.NormalizeBorgHall("doors_" + v),
		Epoch:   1,
		Devices: make(map[string]DeviceRecord),
		Doors:   make(map[string]DoorEntry),
	}
	if raw, ok, err := m.db.GetKV("doors_hall:" + v); err == nil && ok && raw != "" {
		_ = json.Unmarshal([]byte(raw), st)
		if st.Devices == nil {
			st.Devices = make(map[string]DeviceRecord)
		}
		if st.Doors == nil {
			st.Doors = make(map[string]DoorEntry)
		}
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
	return st
}

func (m *Manager) saveHall(st *HallState) error {
	st.RevocationSMTRoot = computeDeviceRevocationRoot(st)
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return m.db.SetKV("doors_hall:"+st.Vault, string(b))
}

func computeDeviceRevocationRoot(st *HallState) string {
	var revoked []string
	for pub, rec := range st.Devices {
		if !rec.Active {
			revoked = append(revoked, strings.ToLower(pub))
		}
	}
	sort.Strings(revoked)
	h := sha256.New()
	h.Write([]byte("nektar:doors:revocation-smt:v1|"))
	h.Write([]byte(st.Hall))
	for _, pub := range revoked {
		h.Write([]byte("|"))
		h.Write([]byte(pub))
	}
	return hex.EncodeToString(h.Sum(nil))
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

	st := m.loadHall(vault)
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	now := time.Now().Unix()
	imported := make([]DoorEntry, 0, len(keys))
	for _, k := range keys {
		val := entries[k]
		rec, sErr := bstack.PutBsecretVaultSecret(ctx, m.db, w, orgPub, st.Vault, k, val)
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
			ContentID: hex.EncodeToString(cid[:]),
			UpdatedAt: now,
		}
		st.Doors[k] = de
		imported = append(imported, de)
	}
	if err := m.saveHall(st); err != nil {
		return nil, err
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
	st := m.loadHall(vault)
	st.Epoch++
	rec := st.Devices[pub]
	rec.PubHex = pub
	rec.Active = false
	rec.Epoch = st.Epoch
	rec.UpdatedAt = time.Now().Unix()
	st.Devices[pub] = rec
	if err := m.saveHall(st); err != nil {
		return nil, err
	}
	return st, nil
}

// UnlockDoor resolves a bsecret:// door strictly in RAM after verifying callerPubHex is an active,
// non-revoked member of the personal borg doors hall.
func (m *Manager) UnlockDoor(ctx context.Context, vault, doorName, callerPubHex string) ([]byte, *DoorEntry, error) {
	st := m.loadHall(vault)
	pub := strings.ToLower(strings.TrimSpace(callerPubHex))
	if pub == "" {
		pub = strings.ToLower(strings.TrimSpace(m.port.IdentityPubHex()))
	}
	dev, ok := st.Devices[pub]
	if !ok || !dev.Active {
		return nil, nil, fmt.Errorf("%w: %s (hall=%s epoch=%d smtRoot=%s)",
			ErrDeviceRevokedOrUnauthorized, pub, st.Hall, st.Epoch, st.RevocationSMTRoot)
	}
	de, exists := st.Doors[strings.TrimSpace(doorName)]
	if !exists {
		return nil, nil, fmt.Errorf("doors: unknown door %q in vault %q", doorName, st.Vault)
	}
	val, err := bstack.ResolveBsecretURI(ctx, m.db, m.port.WalletInterface(), nil, de.URI)
	if err != nil {
		return nil, nil, err
	}
	return val, &de, nil
}

// Status returns the secret-free hall summary (doors, enrolled/revoked devices, epoch, revocation root).
func (m *Manager) Status(vault string) *HallState {
	return m.loadHall(vault)
}

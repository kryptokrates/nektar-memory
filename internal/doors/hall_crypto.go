package doors

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/lightwebinc/borg/borgrec"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/store"
)

const hallVaultEncryptionPrefix = "nektar:doors:hall:v2:"

func hallEncryptionKeyID(vault string) string {
	return hallVaultEncryptionPrefix + normVaultName(vault)
}

func (m *Manager) ensureDeviceKey() (*bstack.LocalDeviceVaultKey, error) {
	if m == nil {
		return nil, errors.New("doors: nil manager")
	}
	if m.deviceKey != nil {
		return m.deviceKey, nil
	}
	dir := ""
	if m.port != nil {
		dir = m.port.DataDir()
	}
	dk, err := bstack.LoadOrCreateLocalDeviceKey(dir)
	if err != nil {
		return nil, err
	}
	m.deviceKey = dk
	return dk, nil
}

// DevicePubHex returns this machine's non-seed-derivable compressed secp256k1 vault device public key.
func (m *Manager) DevicePubHex() string {
	dk, err := m.ensureDeviceKey()
	if err != nil || dk == nil {
		return ""
	}
	return dk.PubHex()
}

func (m *Manager) extractHallPlaintext(vault string, f store.FragmentRecord) ([]byte, bool) {
	switch {
	case f.Level >= 80 && len(f.Ciphertext) > 0 && m.port != nil:
		dec, err := m.port.DecryptAtRest(context.Background(), hallEncryptionKeyID(vault), f.Ciphertext)
		return dec, err == nil
	case len(f.Data) > 0:
		return append([]byte(nil), f.Data...), true
	default:
		return nil, false
	}
}

func (m *Manager) decodeVerifiedHallFragment(vault, expectedSigner string, f store.FragmentRecord) (*HallState, bool) {
	if f.Forgotten || f.Class != "doors-hall" || len(f.Provenance) == 0 {
		return nil, false
	}
	plain, ok := m.extractHallPlaintext(vault, f)
	if !ok {
		return nil, false
	}
	defer core.ZeroBytes(plain)
	hdpBytes, hErr := hex.DecodeString(strings.TrimSpace(f.HDP))
	prov, pErr := core.ParseProvenance(f.Provenance)
	if hErr != nil || len(hdpBytes) != 32 || !core.VerifyHDP(plain, f.Provenance, hdpBytes) || pErr != nil {
		return nil, false
	}
	if expectedSigner != "" && !strings.EqualFold(strings.TrimSpace(prov.SignerPub), expectedSigner) {
		return nil, false
	}
	var cand HallState
	if json.Unmarshal(plain, &cand) != nil || normVaultName(cand.Vault) != vault {
		return nil, false
	}
	return &cand, true
}

func (m *Manager) findLatestSignedHall(vault, expectedSigner string) (*HallState, bool) {
	if m == nil || m.db == nil {
		return nil, false
	}
	frags, err := m.db.ListFragments(doorsHallShard)
	if err != nil {
		return nil, false
	}
	for i := len(frags) - 1; i >= 0; i-- {
		if cand, ok := m.decodeVerifiedHallFragment(vault, expectedSigner, frags[i]); ok {
			return cand, true
		}
	}
	return nil, false
}

func normalizeLoadedDoorEntry(de DoorEntry, now int64) DoorEntry {
	if core.IsTopDoorKind(de.Kind) {
		de.Top = true
	}
	if de.GrantMode == "" {
		if de.Top {
			de.GrantMode = "once"
		} else {
			de.GrantMode = "standing"
		}
	}
	de.Stale = de.LastVerifiedAt <= 0 || (now-de.LastVerifiedAt) > DoorStaleSeconds
	return de
}

func (m *Manager) loadHall(vault string) *HallState {
	v := normVaultName(vault)
	expectedSigner := ""
	if m != nil && m.port != nil {
		if spHex, err := m.port.SigningPubKeyHex(context.Background()); err == nil {
			expectedSigner = strings.ToLower(strings.TrimSpace(spHex))
		}
	}
	st, loadedSigned := m.findLatestSignedHall(v, expectedSigner)
	if !loadedSigned {
		hallName := bstack.NormalizeBorgHall("doors_" + v)
		if m != nil && m.port != nil && m.port.WalletInterface() != nil {
			if derived, hErr := bstack.DerivePrincipalHall(context.Background(), m.port.WalletInterface(), "doors-"+v); hErr == nil && derived != "" {
				hallName = derived
			}
		}
		st = &HallState{
			Vault: v, Hall: hallName, Epoch: 1,
		}
	}
	if st.Devices == nil {
		st.Devices = make(map[string]DeviceRecord)
	}
	if st.Doors == nil {
		st.Doors = make(map[string]DoorEntry)
	}
	now := time.Now().Unix()
	if !loadedSigned && m != nil && m.port != nil {
		if ownerPub := strings.ToLower(strings.TrimSpace(m.port.IdentityPubHex())); ownerPub != "" {
			if _, exists := st.Devices[ownerPub]; !exists {
				st.Devices[ownerPub] = DeviceRecord{
					PubHex: ownerPub, Label: "local-owner", Active: true, Epoch: st.Epoch, UpdatedAt: now,
				}
			}
		}
	}
	if devPub := m.DevicePubHex(); devPub != "" {
		if _, exists := st.Devices[devPub]; !exists {
			st.Devices[devPub] = DeviceRecord{
				PubHex: devPub, Label: "local-device", Active: true, Epoch: st.Epoch, UpdatedAt: now,
			}
		}
	}
	st.RevocationSMTRoot = computeDeviceRevocationRoot(st)
	for k, de := range st.Doors {
		st.Doors[k] = normalizeLoadedDoorEntry(de, now)
	}
	return st
}

func (m *Manager) saveHall(st *HallState) error {
	if m == nil || m.db == nil || m.port == nil {
		return errors.New("doors: manager db and wallet port required to sign hall state")
	}
	st.RevocationSMTRoot = computeDeviceRevocationRoot(st)
	plain, err := json.Marshal(st)
	if err != nil {
		return err
	}
	defer core.ZeroBytes(plain)

	nowUnix := time.Now().Unix()
	signPubHex, pkErr := m.port.SigningPubKeyHex(context.Background())
	if pkErr != nil {
		return fmt.Errorf("doors: resolve signing pubkey for hall state: %w", pkErr)
	}
	prov := core.Provenance{Source: "doors:hall", Time: nowUnix, SignerPub: strings.ToLower(strings.TrimSpace(signPubHex))}
	sig, sErr := m.port.SignDigest(context.Background(), core.ProvenanceDigest(plain, prov))
	if sErr != nil {
		return fmt.Errorf("doors: sign hall state: %w", sErr)
	}
	prov.Signature = sig
	provBytes, pErr := core.SerializeProvenanceChecked(prov)
	if pErr != nil {
		return pErr
	}
	hdp := core.ComputeHDPV2(plain, prov)
	ct, eErr := m.port.EncryptAtRest(context.Background(), hallEncryptionKeyID(st.Vault), plain)
	if eErr != nil {
		return fmt.Errorf("doors: encrypt hall state at Vault Level 80: %w", eErr)
	}
	leaf := core.ComputeLeaf(core.Fragment{
		Data: ct, Provenance: prov, HDP: hdp, RecordClass: core.RecordClassFragment, Level: 80,
	})
	_, _, err = m.db.AppendFragment(store.FragmentRecord{
		Shard: doorsHallShard, HDP: core.ToHex(hdp), Leaf: core.ToHex(leaf),
		Data: nil, Ciphertext: ct, Provenance: provBytes, Level: 80, Class: "doors-hall",
		RecordClass: core.RecordClassFragment, CreatedAt: nowUnix, BatchN: -1, LeafIndex: -1,
	})
	return err
}

func parseOrInitHallOriginGroup(st *HallState) ([borgrec.OriginLen]byte, [16]byte, error) {
	var origin [borgrec.OriginLen]byte
	var group [16]byte
	ob, oErr := hex.DecodeString(strings.TrimSpace(st.OriginHex))
	gb, gErr := hex.DecodeString(strings.TrimSpace(st.GroupHex))
	if oErr == nil && len(ob) == borgrec.OriginLen && gErr == nil && len(gb) == 16 {
		copy(origin[:], ob)
		copy(group[:], gb)
		if origin != ([borgrec.OriginLen]byte{}) && group != ([16]byte{}) {
			return origin, group, nil
		}
	}
	var err error
	origin, group, err = bstack.SampleBorgV2OriginAndGroup()
	if err != nil {
		return origin, group, err
	}
	st.OriginHex = hex.EncodeToString(origin[:])
	st.GroupHex = hex.EncodeToString(group[:])
	return origin, group, nil
}

func (m *Manager) activeDeviceWrapTargets(st *HallState) []string {
	ownerPub := ""
	if m != nil && m.port != nil {
		ownerPub = strings.ToLower(strings.TrimSpace(m.port.IdentityPubHex()))
	}
	localDevPub := m.DevicePubHex()
	var targets []string
	seen := make(map[string]bool)
	add := func(p string) {
		norm := strings.ToLower(strings.TrimSpace(p))
		if norm == "" || seen[norm] {
			return
		}
		seen[norm] = true
		targets = append(targets, norm)
	}
	if localDevPub != "" {
		if rec, ok := st.Devices[localDevPub]; !ok || rec.Active {
			add(localDevPub)
		}
	}
	for pub, rec := range st.Devices {
		if !rec.Active {
			continue
		}
		if ownerPub != "" && strings.EqualFold(pub, ownerPub) && localDevPub != "" && !strings.EqualFold(ownerPub, localDevPub) {
			continue
		}
		add(pub)
	}
	return targets
}

func (m *Manager) unwrapHallEpochKeyAt(st *HallState, origin [borgrec.OriginLen]byte, group [16]byte, epoch uint64) ([32]byte, bool, error) {
	if st == nil || len(st.EpochWraps) == 0 || strings.TrimSpace(st.EpochKeyCommitment) == "" {
		return [32]byte{}, false, nil
	}
	cb, err := hex.DecodeString(strings.TrimSpace(st.EpochKeyCommitment))
	if err != nil {
		return [32]byte{}, true, fmt.Errorf("doors: invalid epoch commitment: %w", err)
	}
	if len(cb) != 32 {
		return [32]byte{}, true, errors.New("doors: epoch commitment must be 32 bytes")
	}
	dk, err := m.ensureDeviceKey()
	if err != nil {
		return [32]byte{}, true, err
	}
	var commit [32]byte
	copy(commit[:], cb)
	epochKey, uErr := dk.UnwrapEpochKey(st.Hall, origin, group, max(epoch, uint64(1)), commit, st.EpochWraps)
	if uErr != nil {
		return [32]byte{}, true, uErr
	}
	return epochKey, true, nil
}

func (m *Manager) ensureHallEpochKeyLocked(st *HallState) ([32]byte, [borgrec.OriginLen]byte, [16]byte, error) {
	origin, group, err := parseOrInitHallOriginGroup(st)
	if err != nil {
		return [32]byte{}, origin, group, err
	}
	effEpoch := max(st.Epoch, uint64(1))
	st.Epoch = effEpoch
	epochKey, hasWraps, uErr := m.unwrapHallEpochKeyAt(st, origin, group, effEpoch)
	if uErr != nil {
		return [32]byte{}, origin, group, fmt.Errorf("doors: unwrap hall epoch %d key with local device key: %w", effEpoch, uErr)
	}
	if !hasWraps {
		return m.mintFreshHallEpochKeyLocked(st, origin, group)
	}
	targets := m.activeDeviceWrapTargets(st)
	for _, t := range targets {
		if st.EpochWraps[t] == "" {
			wraps, wErr := bstack.WrapEpochKeyForDevices(st.Hall, origin, group, effEpoch, epochKey, targets)
			if wErr != nil {
				core.Zero32Array(&epochKey)
				return [32]byte{}, origin, group, wErr
			}
			st.EpochWraps = wraps
			break
		}
	}
	return epochKey, origin, group, nil
}

func (m *Manager) mintFreshHallEpochKeyLocked(st *HallState, origin [borgrec.OriginLen]byte, group [16]byte) ([32]byte, [borgrec.OriginLen]byte, [16]byte, error) {
	epochKey, commit, err := bstack.SampleRandomEpochKey()
	if err != nil {
		return [32]byte{}, origin, group, err
	}
	targets := m.activeDeviceWrapTargets(st)
	wraps, err := bstack.WrapEpochKeyForDevices(st.Hall, origin, group, max(st.Epoch, uint64(1)), epochKey, targets)
	if err != nil {
		core.Zero32Array(&epochKey)
		return [32]byte{}, origin, group, err
	}
	st.EpochKeyCommitment = hex.EncodeToString(commit[:])
	st.EpochWraps = wraps
	return epochKey, origin, group, nil
}

func (m *Manager) unwrapCurrentHallKeyForResolve(st *HallState) ([32]byte, bool, error) {
	if st == nil {
		return [32]byte{}, false, nil
	}
	origin, group, oErr := parseOrInitHallOriginGroup(st)
	if oErr != nil {
		return [32]byte{}, false, nil //nolint:nilerr // fall back to legacy resolution if origin unavailable
	}
	return m.unwrapHallEpochKeyAt(st, origin, group, max(st.Epoch, uint64(1)))
}

func (m *Manager) resolveDoorAtHallEpoch(ctx context.Context, st *HallState, hc *http.Client, uri string, minEpoch uint64, priorEpochKey *[32]byte) ([]byte, error) {
	if priorEpochKey != nil {
		return bstack.ResolveBsecretURIWithEpochKey(ctx, bstack.ResolveBsecretEpochInput{
			KV: m.db, OwnerWallet: m.port.WalletInterface(), HTTPClient: hc, URI: uri, MinEpoch: minEpoch, ExplicitEpochKey: priorEpochKey,
		})
	}
	epochKey, hasWraps, uErr := m.unwrapCurrentHallKeyForResolve(st)
	if uErr != nil {
		return nil, fmt.Errorf("%w: device cannot unwrap epoch %d key: %w", ErrDeviceRevokedOrUnauthorized, st.Epoch, uErr)
	}
	if hasWraps {
		defer core.Zero32Array(&epochKey)
		return bstack.ResolveBsecretURIWithEpochKey(ctx, bstack.ResolveBsecretEpochInput{
			KV: m.db, OwnerWallet: m.port.WalletInterface(), HTTPClient: hc, URI: uri, MinEpoch: minEpoch, ExplicitEpochKey: &epochKey,
		})
	}
	return bstack.ResolveBsecretURIAtEpoch(ctx, m.db, m.port.WalletInterface(), hc, uri, minEpoch)
}

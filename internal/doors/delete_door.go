package doors

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

// DeleteDoor shreds a named bsecret:// door from vault, overwrites its KV slot with a 1-byte tombstone,
// advances the hall epoch, and rotates remaining doors so prior-epoch ciphertexts are rejected.
func (m *Manager) DeleteDoor(ctx context.Context, vault, doorName string) error {
	if m == nil || m.db == nil || m.port == nil {
		return errors.New("doors: manager not initialized")
	}
	rawTrim := strings.TrimSpace(doorName)
	normPath := core.NormalizeDoorPath(rawTrim)
	normFlat := core.NormalizeDoorIdentifier(rawTrim)
	doorsHallMu.Lock()
	defer doorsHallMu.Unlock()
	st := m.loadHall(vault)
	var targetKey string
	for k := range st.Doors {
		if (normPath != "" && strings.EqualFold(k, normPath)) ||
			(normFlat != "" && strings.EqualFold(k, normFlat)) ||
			strings.EqualFold(k, rawTrim) {
			targetKey = k
			break
		}
	}
	if targetKey == "" {
		return fmt.Errorf("doors: secret %q not found in vault %q", doorName, st.Vault)
	}
	oldEntry := st.Doors[targetKey]
	delete(st.Doors, targetKey)
	st.Epoch = max(st.Epoch, uint64(1)) + 1
	if w := m.port.WalletInterface(); w != nil {
		if orgPub, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(m.port.IdentityPubHex()))); err == nil && len(orgPub) == 33 {
			_, _ = bstack.PutBsecretVaultSecretAtEpoch(ctx, bstack.PutBsecretEpochInput{
				KV: m.db, OwnerWallet: w, OrgPub: orgPub,
				VaultName: st.Vault, SecretName: targetKey, Epoch: 0, Value: []byte{0},
			})
		}
	}
	if err := m.rotateHallDoorsToEpochLocked(ctx, st); err != nil {
		return err
	}
	if err := m.saveHall(st); err != nil {
		return err
	}
	_ = memindex.RecordVaultAuditDB(ctx, m.db, memindex.VaultAuditEntry{
		Event:       "door_shredded",
		Actor:       "owner",
		Space:       st.Vault,
		Target:      oldEntry.URI,
		Outcome:     "epoch_rotated",
		Fingerprint: oldEntry.ContentID,
	})
	return nil
}

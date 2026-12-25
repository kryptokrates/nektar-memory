package uisurface

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/fraglaw"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

var reSafeSecretName = regexp.MustCompile(`[^a-zA-Z0-9_.-]+`)

// VaultSecretItem unifies bsecret:// Secret Doors and [!LOCK] tier-80 secrets into one clean Vault view.
// Secret values are NEVER included in list responses — AI agents see at most the safe bsecret:// handle.
type VaultSecretItem struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"` // "door" | "lock"
	Space     string `json:"space"`
	Seq       int64  `json:"seq,omitempty"`
	Name      string `json:"name"`
	Handle    string `json:"handle,omitempty"` // e.g. "bsecret://stripe_key" (safe for AI reference)
	Masked    string `json:"masked"`
	EHShort   string `json:"ehShort,omitempty"`
	CreatedAt int64  `json:"createdAt"`
	Stale     bool   `json:"stale,omitempty"`
}

// VaultListResult returns secret-free metadata for the dedicated Vault tab.
type VaultListResult struct {
	OK         bool              `json:"ok"`
	TotalCount int               `json:"totalCount"`
	Items      []VaultSecretItem `json:"items"`
}

func doorsMgr(app *service.App) *doors.Manager {
	return doors.NewManager(app.DB, app.Port, bstack.NewGroupRegistry())
}

func sanitizeDoorVaultName(space string) string {
	sp := strings.TrimSpace(space)
	if sp == "" || strings.EqualFold(sp, "all") {
		return "brain"
	}
	return fraglaw.SanitizeJudgeShard(sp)
}

// BuildVaultList lists all named bsecret:// Doors and tier-80 [!LOCK] Vault items with zero plaintext values.
func BuildVaultList(ctx context.Context, app *service.App, req RPCRequest) (*VaultListResult, error) {
	spaces, err := listUserSpaces(ctx, app)
	if err != nil {
		return nil, err
	}
	spaceFilter := strings.TrimSpace(req.Space)
	if strings.EqualFold(spaceFilter, "all") {
		spaceFilter = ""
	}
	items := append(collectVaultDoorItems(app, spaces, spaceFilter), collectVaultLockItems(ctx, app, spaceFilter)...)
	items = filterAndSortVaultItems(items, req.Search)
	return &VaultListResult{OK: true, TotalCount: len(items), Items: items}, nil
}

func collectVaultDoorItems(app *service.App, spaces []string, spaceFilter string) []VaultSecretItem {
	mgr := doorsMgr(app)
	doorSpaces := append([]string{"brain"}, spaces...)
	seen := make(map[string]bool, len(doorSpaces))
	var items []VaultSecretItem
	for _, sp := range doorSpaces {
		lowSp := sanitizeDoorVaultName(sp)
		if lowSp == "" || seen[lowSp] {
			continue
		}
		seen[lowSp] = true
		if spaceFilter != "" && !strings.EqualFold(lowSp, spaceFilter) && !strings.EqualFold(lowSp, sanitizeDoorVaultName(spaceFilter)) {
			continue
		}
		st := mgr.Status(lowSp)
		if st == nil {
			continue
		}
		for _, d := range st.Doors {
			handle := d.URI
			if handle == "" {
				handle = "bsecret://" + d.Name
			}
			items = append(items, VaultSecretItem{
				ID:        fmt.Sprintf("door:%s:%s", lowSp, d.Name),
				Kind:      "door",
				Space:     lowSp,
				Name:      d.Name,
				Handle:    handle,
				Masked:    "••••••••••••",
				EHShort:   shortStr(d.ContentID, 8),
				CreatedAt: d.UpdatedAt,
				Stale:     d.Stale,
			})
		}
	}
	return items
}

func collectVaultLockItems(ctx context.Context, app *service.App, spaceFilter string) []VaultSecretItem {
	locked, err := app.ListLockedItems(ctx, spaceFilter)
	if err != nil {
		return nil
	}
	var items []VaultSecretItem
	for _, li := range locked {
		if isSystemSpace(li.Space) {
			continue
		}
		label := strings.TrimSpace(li.Path)
		if label == "" {
			label = fmt.Sprintf("Locked secret #%d", li.Seq)
		}
		items = append(items, VaultSecretItem{
			ID:        fmt.Sprintf("lock:%s#%d", li.Space, li.Seq),
			Kind:      "lock",
			Space:     li.Space,
			Seq:       li.Seq,
			Name:      label,
			Masked:    "••••••••••••",
			EHShort:   li.EHShort,
			CreatedAt: li.CreatedAt,
		})
	}
	return items
}

func filterAndSortVaultItems(items []VaultSecretItem, rawSearch string) []VaultSecretItem {
	if qLow := strings.ToLower(strings.TrimSpace(rawSearch)); qLow != "" {
		filtered := items[:0]
		for _, it := range items {
			if strings.Contains(strings.ToLower(it.Name), qLow) ||
				strings.Contains(strings.ToLower(it.Handle), qLow) ||
				strings.Contains(strings.ToLower(it.Space), qLow) {
				filtered = append(filtered, it)
			}
		}
		items = filtered
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].CreatedAt != items[j].CreatedAt {
			return items[i].CreatedAt > items[j].CreatedAt
		}
		return items[i].ID < items[j].ID
	})
	if items == nil {
		return []VaultSecretItem{}
	}
	return items
}

func execVaultAdd(ctx context.Context, app *service.App, req RPCRequest) (any, error) {
	if !req.IsOwner {
		return nil, errors.New("vault.add: adding Vault secrets requires human owner authorization")
	}
	val := strings.TrimSpace(req.Value)
	if val == "" {
		val = strings.TrimSpace(req.Text)
	}
	if val == "" {
		return nil, errors.New("vault.add: secret value is required")
	}
	sp := strings.TrimSpace(req.Space)
	if sp == "" || strings.EqualFold(sp, "all") {
		sp = memengine.PersonalSpace
	}
	slug := strings.Trim(reSafeSecretName.ReplaceAllString(strings.TrimSpace(req.Name), "_"), "_.-")
	if slug != "" {
		vName := sanitizeDoorVaultName(sp)
		rawBytes := []byte(val)
		de, err := doorsMgr(app).AddDoor(ctx, doors.AddDoorInput{
			Vault: vName,
			Name:  slug,
			Value: rawBytes,
			Kind:  firstNonEmptyStr(req.Kind, "secret"),
			Why:   strings.TrimSpace(req.Reason),
		})
		core.ZeroBytes(rawBytes)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "kind": "door", "space": vName, "name": de.Name, "handle": de.URI}, nil
	}
	rem, err := app.Remember(ctx, "owner", memengine.RememberInput{
		Shard:  sp,
		Branch: "main",
		Level:  memengine.LockedNoteLevel,
		Text:   val,
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "kind": "lock", "space": sp, "seq": rem.Seq}, nil
}

func execVaultReveal(ctx context.Context, app *service.App, req RPCRequest) (any, error) {
	if !req.IsOwner {
		return nil, errors.New("ERR_VAULT_PROTECTED: Vault secret reveal is RAM-only for the human owner (blocked for AI agents)")
	}
	sp := strings.TrimSpace(req.Space)
	if sp == "" {
		sp = "brain"
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind == "door" || (req.Seq <= 0 && strings.TrimSpace(req.Name) != "") {
		pubHex := ""
		if app.Port != nil {
			pubHex = app.Port.IdentityPubHex()
		}
		vName := sanitizeDoorVaultName(sp)
		raw, de, err := doorsMgr(app).UnlockDoor(ctx, vName, req.Name, pubHex)
		if err != nil {
			return nil, err
		}
		valStr := string(raw)
		core.ZeroBytes(raw)
		if app.Index != nil {
			_ = app.Index.RecordVaultAudit(ctx, memindex.VaultAuditEntry{
				Event: "vault_ui_ram_reveal", Actor: "owner", Space: sp, Target: de.URI, Outcome: "ram_30s",
			})
		}
		return map[string]any{"ok": true, "kind": "door", "space": sp, "name": de.Name, "handle": de.URI, "value": valStr, "ttlSeconds": 30}, nil
	}
	if req.Seq <= 0 {
		return nil, errors.New("vault.reveal: name (for door) or seq > 0 (for locked item) is required")
	}
	item, err := app.ReadLockedItem(ctx, sp, req.Seq)
	if err != nil {
		return nil, err
	}
	if app.Index != nil {
		_ = app.Index.RecordVaultAudit(ctx, memindex.VaultAuditEntry{
			Event: "vault_ui_ram_reveal", Actor: "owner", Space: sp, Target: fmt.Sprintf("%s#%d", sp, req.Seq), Outcome: "ram_30s",
		})
	}
	return map[string]any{"ok": true, "kind": "lock", "space": sp, "seq": item.Seq, "value": item.Text, "ttlSeconds": 30}, nil
}

func execVaultRotate(ctx context.Context, app *service.App, req RPCRequest) (any, error) {
	if !req.IsOwner {
		return nil, errors.New("vault.rotate: rotating Vault secrets requires human owner authorization")
	}
	val := strings.TrimSpace(req.Value)
	if val == "" {
		val = strings.TrimSpace(req.Text)
	}
	if val == "" {
		return nil, errors.New("vault.rotate: new secret value is required")
	}
	sp := strings.TrimSpace(req.Space)
	if sp == "" {
		sp = memengine.PersonalSpace
	}
	if strings.ToLower(strings.TrimSpace(req.Kind)) == "door" || (req.Seq <= 0 && strings.TrimSpace(req.Name) != "") {
		return execVaultAdd(ctx, app, RPCRequest{Space: sp, Name: req.Name, Value: val, IsOwner: true, Caller: "owner"})
	}
	if req.Seq <= 0 {
		return nil, errors.New("vault.rotate: name or seq > 0 is required")
	}
	updated, err := app.UpdateLockedItem(ctx, sp, req.Seq, val)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "kind": "lock", "space": sp, "seq": updated.Seq}, nil
}

func execVaultShred(ctx context.Context, app *service.App, req RPCRequest) (any, error) {
	if !req.IsOwner {
		return nil, errors.New("vault.shred: shredding Vault secrets requires human owner authorization")
	}
	sp := strings.TrimSpace(req.Space)
	if sp == "" {
		sp = memengine.PersonalSpace
	}
	if req.Seq > 0 {
		if err := app.Engine.Forget(ctx, sp, req.Seq); err != nil {
			return nil, err
		}
		if app.Index != nil {
			_ = app.Index.RecordVaultAudit(ctx, memindex.VaultAuditEntry{
				Event: "vault_item_shredded", Actor: "owner", Space: sp, Target: fmt.Sprintf("%s#%d", sp, req.Seq), Outcome: "shredded",
			})
		}
		return map[string]any{"ok": true, "kind": "lock", "space": sp, "seq": req.Seq, "disposition": "shredded"}, nil
	}
	slug := strings.Trim(reSafeSecretName.ReplaceAllString(strings.TrimSpace(req.Name), "_"), "_.-")
	if slug == "" {
		return nil, errors.New("vault.shred: seq > 0 or secret name is required")
	}
	vName := sanitizeDoorVaultName(sp)
	if err := doorsMgr(app).DeleteDoor(ctx, vName, slug); err != nil {
		return nil, err
	}
	if app.Index != nil {
		_ = app.Index.RecordVaultAudit(ctx, memindex.VaultAuditEntry{
			Event: "vault_door_shredded", Actor: "owner", Space: vName, Target: "bsecret://" + slug, Outcome: "shredded",
		})
	}
	return map[string]any{"ok": true, "kind": "door", "space": vName, "name": slug, "disposition": "shredded"}, nil
}

func shortStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

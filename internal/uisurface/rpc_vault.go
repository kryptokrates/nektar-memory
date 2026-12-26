package uisurface

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/fraglaw"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

var (
	reSafeSecretName   = regexp.MustCompile(`[^a-zA-Z0-9_.-]+`)
	reSyntheticFragRef = regexp.MustCompile(`^fragment-[0-9a-fA-F]+#__lock_([0-9]+)$`)
)

// VaultMemoryLink connects a Vault item back to an active Context/Public memory fragment that extracted or references it.
type VaultMemoryLink struct {
	Space    string `json:"space"`
	Seq      int64  `json:"seq"`
	Title    string `json:"title"`
	Relation string `json:"relation"` // "extracted_from" | "referenced_by"
}

// VaultSpaceChip summarizes Vault items in one canonical user Space.
type VaultSpaceChip struct {
	Name       string `json:"name"`
	DoorCount  int    `json:"doorCount"`
	LockCount  int    `json:"lockCount"`
	TotalCount int    `json:"totalCount"`
}

// VaultSecretItem unifies bsecret:// Secret Doors and [!LOCK] tier-80 secrets into one clean Vault view.
// Secret values are NEVER included in list responses — AI agents see at most the safe bsecret:// handle.
type VaultSecretItem struct {
	ID             string            `json:"id"`
	Kind           string            `json:"kind"` // "door" | "lock"
	Space          string            `json:"space"`
	Seq            int64             `json:"seq,omitempty"`
	Name           string            `json:"name"`
	Title          string            `json:"title,omitempty"`
	Subpath        string            `json:"subpath,omitempty"` // e.g. "aws/prod" for hierarchical Vault folders
	Handle         string            `json:"handle,omitempty"`  // e.g. "bsecret://personal/aws/prod/STRIPE_KEY" (safe for AI reference)
	DoorKind       string            `json:"doorKind,omitempty"`
	GrantMode      string            `json:"grantMode,omitempty"`
	Top            bool              `json:"top,omitempty"`
	Masked         string            `json:"masked"`
	EHShort        string            `json:"ehShort,omitempty"`
	ContentHash    string            `json:"contentHash,omitempty"`
	Leaf           string            `json:"leaf,omitempty"`
	AnchorTxID     string            `json:"anchorTxid,omitempty"`
	BatchN         int64             `json:"batchN,omitempty"`
	Version        int               `json:"version,omitempty"`
	HasHistory     bool              `json:"hasHistory,omitempty"`
	Epoch          uint64            `json:"epoch,omitempty"`
	AuthorLabel    string            `json:"authorLabel,omitempty"`
	Why            string            `json:"why,omitempty"`
	LinkedMemories []VaultMemoryLink `json:"linkedMemories,omitempty"`
	CreatedAt      int64             `json:"createdAt"`
	Stale          bool              `json:"stale,omitempty"`
}

// VaultListResult returns secret-free metadata for the Vault sub-tab inside Memory.
type VaultListResult struct {
	OK         bool              `json:"ok"`
	TotalCount int               `json:"totalCount"`
	Spaces     []VaultSpaceChip  `json:"spaces,omitempty"`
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

func discoverHallVaultNames(app *service.App) []string {
	if app == nil || app.DB == nil {
		return nil
	}
	frags, err := app.DB.ListFragments("__revocations__")
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, f := range frags {
		if f.Forgotten || f.Class != "doors-hall" || len(f.Data) == 0 {
			continue
		}
		var doc struct {
			Vault string `json:"vault"`
		}
		if json.Unmarshal(f.Data, &doc) == nil {
			v := strings.ToLower(strings.TrimSpace(doc.Vault))
			if v != "" && !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	return out
}

func buildCanonicalSpaceMap(userSpaces []string) map[string]string {
	m := make(map[string]string, len(userSpaces)+2)
	hasBrainSpace := false
	for _, sp := range userSpaces {
		if strings.EqualFold(sp, "brain") {
			hasBrainSpace = true
		}
		san := strings.ToLower(sanitizeDoorVaultName(sp))
		if san != "" {
			if _, exists := m[san]; !exists {
				m[san] = sp
			}
		}
		m[strings.ToLower(sp)] = sp
	}
	if !hasBrainSpace {
		m["brain"] = memengine.PersonalSpace
	}
	return m
}

func canonicalDisplaySpace(vaultOrShard string, canonMap map[string]string) string {
	low := strings.ToLower(strings.TrimSpace(vaultOrShard))
	if mapped, ok := canonMap[low]; ok && mapped != "" {
		return mapped
	}
	if low == "" || low == "brain" {
		return memengine.PersonalSpace
	}
	return strings.TrimSpace(vaultOrShard)
}

func matchesSpaceFilter(itemSpace, rawVault, spaceFilter string) bool {
	if spaceFilter == "" {
		return true
	}
	if strings.EqualFold(itemSpace, spaceFilter) || strings.EqualFold(rawVault, spaceFilter) {
		return true
	}
	sanFilter := sanitizeDoorVaultName(spaceFilter)
	if strings.EqualFold(rawVault, sanFilter) || strings.EqualFold(sanitizeDoorVaultName(itemSpace), sanFilter) {
		return true
	}
	return strings.EqualFold(spaceFilter, memengine.PersonalSpace) && strings.EqualFold(rawVault, "brain")
}

// BuildVaultList lists all named bsecret:// Doors and tier-80 [!LOCK] Vault items with zero plaintext values.
func BuildVaultList(ctx context.Context, app *service.App, req RPCRequest) (*VaultListResult, error) {
	spaces, err := listUserSpaces(ctx, app)
	if err != nil {
		return nil, err
	}
	canonMap := buildCanonicalSpaceMap(spaces)
	spaceFilter := strings.TrimSpace(req.Space)
	if strings.EqualFold(spaceFilter, "all") {
		spaceFilter = ""
	}

	allDoors := collectVaultDoorItems(app, spaces, canonMap)
	allLocks := collectVaultLockItems(ctx, app, canonMap)
	allItems := make([]VaultSecretItem, 0, len(allDoors)+len(allLocks))
	allItems = append(allItems, allDoors...)
	allItems = append(allItems, allLocks...)
	enrichVaultMemoryLinks(ctx, app, spaces, allItems)

	chips := buildVaultSpaceChips(spaces, allItems)
	filtered := make([]VaultSecretItem, 0, len(allItems))
	for _, it := range allItems {
		if matchesSpaceFilter(it.Space, "", spaceFilter) {
			filtered = append(filtered, it)
		}
	}
	filtered = filterAndSortVaultItems(filtered, req.Search)
	return &VaultListResult{
		OK:         true,
		TotalCount: len(filtered),
		Spaces:     chips,
		Items:      filtered,
	}, nil
}

func buildVaultSpaceChips(userSpaces []string, allItems []VaultSecretItem) []VaultSpaceChip {
	byName := make(map[string]*VaultSpaceChip, len(userSpaces)+4)
	order := make([]string, 0, len(userSpaces)+4)
	ensure := func(name string) *VaultSpaceChip {
		if c, ok := byName[name]; ok {
			return c
		}
		c := &VaultSpaceChip{Name: name}
		byName[name] = c
		order = append(order, name)
		return c
	}
	for _, sp := range userSpaces {
		if !isSystemSpace(sp) && !strings.HasPrefix(sp, "proof-") {
			ensure(sp)
		}
	}
	for _, it := range allItems {
		if isSystemSpace(it.Space) {
			continue
		}
		c := ensure(it.Space)
		if it.Kind == "door" {
			c.DoorCount++
		} else {
			c.LockCount++
		}
		c.TotalCount++
	}
	sort.Strings(order)
	out := make([]VaultSpaceChip, 0, len(order))
	for _, n := range order {
		c := byName[n]
		if c.TotalCount > 0 || len(order) <= 6 {
			out = append(out, *c)
		}
	}
	return out
}

func isDoorAgeStale(d doors.DoorEntry, nowUnix int64) bool {
	base := d.LastVerifiedAt
	if base <= 0 {
		base = d.UpdatedAt
	}
	return base > 0 && (nowUnix-base) > doors.DoorStaleSeconds
}

func collectVaultDoorItems(app *service.App, spaces []string, canonMap map[string]string) []VaultSecretItem {
	mgr := doorsMgr(app)
	doorSpaces := make([]string, 0, len(spaces)+4)
	doorSpaces = append(doorSpaces, "brain")
	doorSpaces = append(doorSpaces, spaces...)
	doorSpaces = append(doorSpaces, discoverHallVaultNames(app)...)

	seen := make(map[string]bool, len(doorSpaces))
	nowUnix := time.Now().Unix()
	var items []VaultSecretItem
	for _, sp := range doorSpaces {
		lowSp := sanitizeDoorVaultName(sp)
		if lowSp == "" || seen[lowSp] {
			continue
		}
		seen[lowSp] = true
		st := mgr.Status(lowSp)
		if st == nil {
			continue
		}
		dispSpace := canonicalDisplaySpace(lowSp, canonMap)
		for _, d := range st.Doors {
			handle := d.URI
			if handle == "" {
				handle = "bsecret://" + d.Name
			}
			ver := clampDoorVersion(d.Version)
			ep := max(d.Epoch, max(st.Epoch, 1))
			items = append(items, VaultSecretItem{
				ID:          fmt.Sprintf("door:%s:%s", dispSpace, d.Name),
				Kind:        "door",
				Space:       dispSpace,
				Name:        d.Name,
				Title:       d.Name,
				Subpath:     core.DoorSubpathDir(d.Name),
				Handle:      handle,
				DoorKind:    d.Kind,
				GrantMode:   d.GrantMode,
				Top:         d.Top,
				Masked:      "••••••••••••",
				EHShort:     shortStr(d.ContentID, 10),
				ContentHash: d.ContentID,
				Version:     ver,
				HasHistory:  ver > 1,
				Epoch:       ep,
				AuthorLabel: "You",
				Why:         strings.TrimSpace(d.Why),
				CreatedAt:   d.UpdatedAt,
				Stale:       isDoorAgeStale(d, nowUnix),
			})
		}
	}
	return items
}

func humanizeLockedRawLabel(rawPath string, seq int64) (label, subpath string) {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return fmt.Sprintf("Locked note #%d", seq), ""
	}
	if m := reSyntheticFragRef.FindStringSubmatch(p); len(m) == 2 {
		idx, _ := strconv.Atoi(m[1])
		if idx > 0 {
			return fmt.Sprintf("Locked passage #%d (block %d)", seq, idx+1), ""
		}
		return fmt.Sprintf("Locked passage #%d", seq), ""
	}
	base, lockSuffix, hasLock := strings.Cut(p, "#__lock_")
	cleanSlash := strings.Trim(strings.ReplaceAll(base, "\\", "/"), "/")
	if slashIdx := strings.LastIndexByte(cleanSlash, '/'); slashIdx > 0 {
		subpath = cleanSlash[:slashIdx]
	}
	if hasLock {
		idx, _ := strconv.Atoi(lockSuffix)
		if idx > 0 {
			return fmt.Sprintf("%s (locked block %d)", cleanSlash, idx+1), subpath
		}
		return fmt.Sprintf("%s (locked block)", cleanSlash), subpath
	}
	return cleanSlash, subpath
}

func collectVaultLockItems(ctx context.Context, app *service.App, canonMap map[string]string) []VaultSecretItem {
	locked, err := app.ListLockedItems(ctx, "")
	if err != nil {
		return nil
	}
	spaceRecs := make(map[string]map[int64]store.FragmentRecord)
	spaceWriters := make(map[string]map[int64]string)
	loadSpace := func(sp string) (map[int64]store.FragmentRecord, map[int64]string) {
		if m, ok := spaceRecs[sp]; ok {
			return m, spaceWriters[sp]
		}
		_, m := loadSpaceFragmentRecords(app, sp)
		spaceRecs[sp] = m
		var wr map[int64]string
		if app.Index != nil {
			wr = app.Index.NoteWriters(ctx, sp)
		}
		spaceWriters[sp] = wr
		return m, wr
	}

	var items []VaultSecretItem
	for _, li := range locked {
		if isSystemSpace(li.Space) {
			continue
		}
		dispSpace := canonicalDisplaySpace(li.Space, canonMap)
		title, subpath := humanizeLockedRawLabel(li.Path, li.Seq)
		rawName := strings.TrimSpace(li.Path)
		if rawName == "" {
			rawName = title
		}

		recsBySeq, writers := loadSpace(li.Space)
		rec := recsBySeq[li.Seq]
		ver := 1
		if rec.Seq > 0 {
			ver = countSupersedeAncestors(recsBySeq, rec)
		}
		ep := max(rec.LatticeEpoch, 1)
		authorLbl := fragstore.FormatAuthorLabel(fragstore.ResolveFragmentAuthor(rec, writers))
		if authorLbl == "" {
			authorLbl = "You"
		}

		items = append(items, VaultSecretItem{
			ID:          fmt.Sprintf("lock:%s#%d", dispSpace, li.Seq),
			Kind:        "lock",
			Space:       dispSpace,
			Seq:         li.Seq,
			Name:        rawName,
			Title:       title,
			Subpath:     subpath,
			Masked:      "••••••••••••",
			EHShort:     li.EHShort,
			ContentHash: rec.HDP,
			Leaf:        rec.Leaf,
			AnchorTxID:  rec.AnchorTxID,
			BatchN:      rec.BatchN,
			Version:     ver,
			HasHistory:  ver > 1,
			Epoch:       ep,
			AuthorLabel: authorLbl,
			CreatedAt:   li.CreatedAt,
		})
	}
	return items
}

func filterAndSortVaultItems(items []VaultSecretItem, rawSearch string) []VaultSecretItem {
	if qLow := strings.ToLower(strings.TrimSpace(rawSearch)); qLow != "" {
		filtered := items[:0]
		for _, it := range items {
			if strings.Contains(strings.ToLower(it.Name), qLow) ||
				strings.Contains(strings.ToLower(it.Title), qLow) ||
				strings.Contains(strings.ToLower(it.Subpath), qLow) ||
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

func resolveDoorVaultCandidates(space string) []string {
	sp := strings.TrimSpace(space)
	primary := sanitizeDoorVaultName(sp)
	if primary != "brain" && (sp == "" || strings.EqualFold(sp, memengine.PersonalSpace)) {
		return []string{primary, "brain"}
	}
	return []string{primary}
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
	rawName := strings.TrimSpace(req.Name)
	if rawName != "" {
		explicitVault, normPath, isSub, isAll := core.SplitVaultURIOrDoorPattern(rawName)
		if normPath == "" || isSub || isAll {
			return nil, errors.New("vault.add: invalid secret name or subpath (use e.g. STRIPE_KEY or aws/prod/STRIPE_KEY)")
		}
		vName := sanitizeDoorVaultName(sp)
		dispSpace := sp
		if explicitVault != "" {
			vName = sanitizeDoorVaultName(explicitVault)
			dispSpace = explicitVault
		}
		rawBytes := []byte(val)
		de, err := doorsMgr(app).AddDoor(ctx, doors.AddDoorInput{
			Vault: vName,
			Name:  normPath,
			Value: rawBytes,
			Kind:  firstNonEmptyStr(req.Kind, "secret"),
			Why:   strings.TrimSpace(req.Reason),
		})
		core.ZeroBytes(rawBytes)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"ok":      true,
			"kind":    "door",
			"space":   dispSpace,
			"name":    de.Name,
			"subpath": core.DoorSubpathDir(de.Name),
			"handle":  de.URI,
			"version": de.Version,
		}, nil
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
		sp = memengine.PersonalSpace
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind == "door" || (req.Seq <= 0 && strings.TrimSpace(req.Name) != "") {
		pubHex := ""
		if app.Port != nil {
			pubHex = app.Port.IdentityPubHex()
		}
		mgr := doorsMgr(app)
		var (
			raw []byte
			de  *doors.DoorEntry
			err error
		)
		for _, candVault := range resolveDoorVaultCandidates(sp) {
			raw, de, err = mgr.UnlockDoor(ctx, candVault, req.Name, pubHex)
			if err == nil {
				break
			}
		}
		if err != nil {
			return nil, err
		}
		valStr := string(raw)
		core.ZeroBytes(raw)
		if app.Index != nil {
			_ = app.Index.RecordVaultAudit(ctx, memindex.VaultAuditEntry{
				Event: "vault_ui_ram_reveal", Actor: "owner", Space: sp, Target: de.URI, Outcome: "ram_30s", Fingerprint: shortStr(de.ContentID, 12),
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
			Event: "vault_ui_ram_reveal", Actor: "owner", Space: sp, Target: fmt.Sprintf("%s#%d", sp, req.Seq), Outcome: "ram_30s", Fingerprint: item.EHShort,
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
		targetSpace := sp
		mgr := doorsMgr(app)
		for _, cand := range resolveDoorVaultCandidates(sp) {
			if st := mgr.Status(cand); st != nil {
				if _, ok := st.Doors[core.NormalizeDoorPath(req.Name)]; ok {
					targetSpace = cand
					break
				}
			}
		}
		out, err := execVaultAdd(ctx, app, RPCRequest{
			Space:   targetSpace,
			Name:    req.Name,
			Value:   val,
			Reason:  firstNonEmptyStr(req.Reason, "rotated by owner"),
			IsOwner: true,
			Caller:  "owner",
		})
		if err == nil && app.Index != nil {
			if m, ok := out.(map[string]any); ok {
				_ = app.Index.RecordVaultAudit(ctx, memindex.VaultAuditEntry{
					Event:   "vault_door_rotated",
					Actor:   "owner",
					Space:   sp,
					Target:  fmt.Sprint(m["handle"]),
					Outcome: "rotated",
				})
				m["space"] = sp
			}
		}
		return out, err
	}
	if req.Seq <= 0 {
		return nil, errors.New("vault.rotate: name or seq > 0 is required")
	}
	updated, err := app.UpdateLockedItem(ctx, sp, req.Seq, val)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "kind": "lock", "space": sp, "oldSeq": req.Seq, "seq": updated.Seq}, nil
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
	explicitVault, normPath, isSub, isAll := core.SplitVaultURIOrDoorPattern(req.Name)
	if normPath == "" || isSub || isAll {
		normPath = strings.Trim(reSafeSecretName.ReplaceAllString(strings.TrimSpace(req.Name), "_"), "_.-")
	}
	if normPath == "" {
		return nil, errors.New("vault.shred: seq > 0 or secret name is required")
	}
	candidates := resolveDoorVaultCandidates(sp)
	if explicitVault != "" {
		candidates = []string{sanitizeDoorVaultName(explicitVault)}
	}
	mgr := doorsMgr(app)
	var (
		deletedVault string
		lastErr      error
	)
	for _, cand := range candidates {
		err := mgr.DeleteDoor(ctx, cand, normPath)
		if err == nil {
			deletedVault = cand
			lastErr = nil
			break
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	if app.Index != nil {
		_ = app.Index.RecordVaultAudit(ctx, memindex.VaultAuditEntry{
			Event: "vault_door_shredded", Actor: "owner", Space: deletedVault, Target: fmt.Sprintf("bsecret://%s/%s", deletedVault, normPath), Outcome: "shredded",
		})
	}
	return map[string]any{"ok": true, "kind": "door", "space": sp, "name": normPath, "disposition": "shredded"}, nil
}

func shortStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

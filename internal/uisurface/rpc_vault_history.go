package uisurface

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

var reLockTokenInNote = regexp.MustCompile(`\{\{NEKTAR_LOCK:([^:#}]+)#([0-9]+):[^}]+\}\}`)

func firstReadableNoteLine(raw string, seq int64) string {
	clean := reInlineLockRef.ReplaceAllString(raw, "")
	for _, ln := range strings.Split(strings.ReplaceAll(clean, "\r\n", "\n"), "\n") {
		t := strings.TrimLeft(strings.TrimSpace(ln), "#>*-\t ")
		t = strings.Trim(t, "`")
		if t == "" || strings.HasPrefix(t, "[🔒") {
			continue
		}
		if len(t) > 72 {
			return t[:72] + "..."
		}
		return t
	}
	return fmt.Sprintf("Memory #%d", seq)
}

func clampDoorVersion(v uint64) int {
	if v == 0 {
		return 1
	}
	if v > uint64(math.MaxInt) {
		return math.MaxInt
	}
	return int(v)
}

func doorMatchTokens(it VaultSecretItem) []string {
	var toks []string
	base := it.Name
	if slash := strings.LastIndexByte(base, '/'); slash >= 0 {
		base = base[slash+1:]
	}
	upper := strings.ToUpper(reSafeSecretName.ReplaceAllString(base, "_"))
	if len(upper) >= 3 {
		toks = append(toks, "{{"+upper+"}}")
	}
	if it.Handle != "" {
		toks = append(toks, it.Handle)
	}
	return toks
}

func buildVaultLinkIndexes(items []VaultSecretItem) (map[string][]int, map[int][]string) {
	lockIdx := make(map[string][]int)
	doorTokens := make(map[int][]string)
	for i := range items {
		switch {
		case items[i].Kind == "lock" && items[i].Seq > 0:
			key := fmt.Sprintf("%s#%d", strings.ToLower(items[i].Space), items[i].Seq)
			lockIdx[key] = append(lockIdx[key], i)
		case items[i].Kind == "door":
			if toks := doorMatchTokens(items[i]); len(toks) > 0 {
				doorTokens[i] = toks
			}
		}
	}
	return lockIdx, doorTokens
}

func enrichVaultMemoryLinks(ctx context.Context, app *service.App, spaces []string, items []VaultSecretItem) {
	if app == nil || app.DB == nil || app.Engine == nil || len(items) == 0 {
		return
	}
	lockIdx, doorTokens := buildVaultLinkIndexes(items)
	for _, sp := range spaces {
		if !isSystemSpace(sp) {
			linkSpaceMemoriesToVault(ctx, app, sp, items, lockIdx, doorTokens)
		}
	}
}

func linkSpaceMemoriesToVault(ctx context.Context, app *service.App, sp string, items []VaultSecretItem, lockIdx map[string][]int, doorTokens map[int][]string) {
	frags, err := app.DB.ListFragments(sp)
	if err != nil || len(frags) == 0 {
		return
	}
	sup := app.Engine.CollectSupersededSeqs(sp)
	for _, r := range frags {
		if isSkippedMemoryRecord(r, sup) {
			continue
		}
		plainBytes, ok := app.Engine.OpenFragmentPlaintext(ctx, r, memengine.OpenPlaintextOpts{Principal: memengine.OwnerPrincipal()})
		if !ok || len(plainBytes) == 0 {
			continue
		}
		linkNoteToVaultItems(sp, r.Seq, string(plainBytes), items, lockIdx, doorTokens)
	}
}

func linkNoteToVaultItems(sp string, noteSeq int64, txt string, items []VaultSecretItem, lockIdx map[string][]int, doorTokens map[int][]string) {
	noteTitle := firstReadableNoteLine(txt, noteSeq)
	for _, m := range reLockTokenInNote.FindAllStringSubmatch(txt, -1) {
		lSp := strings.ToLower(strings.TrimSpace(m[1]))
		if lSp == "" {
			lSp = strings.ToLower(sp)
		}
		lSeq, pErr := strconv.ParseInt(m[2], 10, 64)
		if pErr != nil || lSeq <= 0 {
			continue
		}
		for _, idx := range lockIdx[fmt.Sprintf("%s#%d", lSp, lSeq)] {
			appendUniqueMemoryLink(&items[idx], VaultMemoryLink{
				Space:    sp,
				Seq:      noteSeq,
				Title:    noteTitle,
				Relation: "extracted_from",
			})
			if reSyntheticFragRef.MatchString(strings.TrimSpace(items[idx].Name)) || strings.HasPrefix(items[idx].Title, "Locked passage #") {
				items[idx].Title = fmt.Sprintf("Locked block in %q", noteTitle)
			}
		}
	}
	for idx, toks := range doorTokens {
		if containsAnyToken(txt, toks) {
			appendUniqueMemoryLink(&items[idx], VaultMemoryLink{
				Space:    sp,
				Seq:      noteSeq,
				Title:    noteTitle,
				Relation: "referenced_by",
			})
		}
	}
}

func containsAnyToken(txt string, toks []string) bool {
	for _, tok := range toks {
		if strings.Contains(txt, tok) {
			return true
		}
	}
	return false
}

func appendUniqueMemoryLink(it *VaultSecretItem, link VaultMemoryLink) {
	for _, existing := range it.LinkedMemories {
		if existing.Space == link.Space && existing.Seq == link.Seq {
			return
		}
	}
	it.LinkedMemories = append(it.LinkedMemories, link)
}

// VaultVersionNode represents one non-destructive encrypted revision of a Vault item.
// Plaintext secret values are NEVER included.
type VaultVersionNode struct {
	Version     int    `json:"version"`
	Space       string `json:"space"`
	Seq         int64  `json:"seq,omitempty"`
	HDP         string `json:"hdp,omitempty"`
	Leaf        string `json:"leaf,omitempty"`
	ContentHash string `json:"contentHash,omitempty"`
	EHShort     string `json:"ehShort,omitempty"`
	Epoch       uint64 `json:"epoch"`
	AuthorLabel string `json:"authorLabel"`
	Summary     string `json:"summary"`
	CreatedAt   int64  `json:"createdAt"`
	AnchorTxID  string `json:"anchorTxid,omitempty"`
	BatchN      int64  `json:"batchN,omitempty"`
	Forgotten   bool   `json:"forgotten,omitempty"`
	IsActive    bool   `json:"isActive"`
}

// VaultAuditItem summarizes one secret-free Vault event from vault_audit_log.
type VaultAuditItem struct {
	Event       string `json:"event"`
	Label       string `json:"label"`
	ActorLabel  string `json:"actorLabel"`
	Outcome     string `json:"outcome"`
	Fingerprint string `json:"fingerprint,omitempty"`
	CreatedAt   int64  `json:"createdAt"`
}

// VaultHistoryResult returns secret-free encrypted revision lineage and audit history for one Vault secret.
type VaultHistoryResult struct {
	OK             bool               `json:"ok"`
	Kind           string             `json:"kind"`
	Space          string             `json:"space"`
	TipSeq         int64              `json:"tipSeq,omitempty"`
	CurrentVersion int                `json:"currentVersion"`
	Versions       []VaultVersionNode `json:"versions"`
	Audit          []VaultAuditItem   `json:"audit,omitempty"`
}

// BuildVaultHistory returns the non-destructive arXiv:2506.13246v1 encrypted lineage and secret-free audit log
// for either a [!LOCK] Vault fragment (seq > 0) or a bsecret:// Secret Door (name != "").
// Strictly requires human owner authorization and NEVER decrypts or returns secret values.
func BuildVaultHistory(ctx context.Context, app *service.App, req RPCRequest) (*VaultHistoryResult, error) {
	if !req.IsOwner {
		return nil, errors.New("ERR_VAULT_PROTECTED: Vault history requires human owner authorization")
	}
	sp := strings.TrimSpace(req.Space)
	if sp == "" {
		sp = memengine.PersonalSpace
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind == "door" || (req.Seq <= 0 && strings.TrimSpace(req.Name) != "") {
		return buildDoorVaultHistory(ctx, app, sp, strings.TrimSpace(req.Name))
	}
	if req.Seq <= 0 {
		return nil, errors.New("vault.history: name (for door) or seq > 0 (for locked item) is required")
	}
	return buildLockedFragmentVaultHistory(ctx, app, sp, req.Seq)
}

func buildDoorVaultHistory(ctx context.Context, app *service.App, sp, rawName string) (*VaultHistoryResult, error) {
	normName := core.NormalizeDoorPath(rawName)
	if normName == "" {
		return nil, errors.New("vault.history: valid door name is required")
	}
	mgr := doorsMgr(app)
	var (
		foundDoor *doors.DoorEntry
		foundHall *doors.HallState
	)
	for _, cand := range resolveDoorVaultCandidates(sp) {
		st := mgr.Status(cand)
		if st == nil {
			continue
		}
		if d, ok := st.Doors[normName]; ok {
			dCopy := d
			foundDoor = &dCopy
			foundHall = st
			break
		}
	}
	if foundDoor == nil {
		return nil, fmt.Errorf("vault.history: door %q not found in %q", normName, sp)
	}

	ver := clampDoorVersion(foundDoor.Version)
	ep := max(foundDoor.Epoch, uint64(1))
	if foundHall != nil && foundHall.Epoch > ep {
		ep = foundHall.Epoch
	}
	sum := "Active sealed secret handle"
	if foundDoor.Why != "" {
		sum = foundDoor.Why
	} else if ver > 1 {
		sum = fmt.Sprintf("Rotated secret value (v%d)", ver)
	}

	versions := []VaultVersionNode{{
		Version:     ver,
		Space:       sp,
		ContentHash: foundDoor.ContentID,
		EHShort:     shortStr(foundDoor.ContentID, 12),
		Epoch:       ep,
		AuthorLabel: "You",
		Summary:     sum,
		CreatedAt:   foundDoor.UpdatedAt,
		IsActive:    true,
	}}

	targets := map[string]bool{
		strings.ToLower(foundDoor.URI): true,
		strings.ToLower(normName):      true,
	}
	audit := collectMatchingVaultAudit(ctx, app, targets)
	return &VaultHistoryResult{
		OK:             true,
		Kind:           "door",
		Space:          sp,
		CurrentVersion: ver,
		Versions:       versions,
		Audit:          audit,
	}, nil
}

func resolveActualLockedSpace(ctx context.Context, app *service.App, sp string, seq int64) string {
	if rec, err := app.DB.GetFragment(sp, seq); err == nil && rec.Seq > 0 {
		return sp
	}
	spaces, err := listUserSpaces(ctx, app)
	if err != nil {
		return sp
	}
	canonMap := buildCanonicalSpaceMap(spaces)
	for _, cand := range spaces {
		if strings.EqualFold(canonicalDisplaySpace(cand, canonMap), sp) {
			if rec, gErr := app.DB.GetFragment(cand, seq); gErr == nil && rec.Seq > 0 {
				return cand
			}
		}
	}
	return sp
}

func buildLockedFragmentVaultHistory(ctx context.Context, app *service.App, sp string, seq int64) (*VaultHistoryResult, error) {
	actualSp := resolveActualLockedSpace(ctx, app, sp, seq)
	frags, bySeq := loadSpaceFragmentRecords(app, actualSp)
	if len(frags) == 0 || bySeq[seq].Seq == 0 {
		return nil, fmt.Errorf("vault.history: %s#%d not found", sp, seq)
	}
	if bySeq[seq].Level < memengine.LockedNoteLevel {
		return nil, fmt.Errorf("vault.history: %s#%d is not a Vault item", sp, seq)
	}

	nextBySeq := make(map[int64]int64)
	for _, f := range frags {
		if prevSeq, _ := supersedesTarget(f, actualSp); prevSeq > 0 {
			nextBySeq[prevSeq] = f.Seq
		}
	}
	tipSeq := seq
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
		if !ok || rec.Level < memengine.LockedNoteLevel {
			break
		}
		seenBack[curSeq] = true
		chain = append(chain, rec)
		prev, _ := supersedesTarget(rec, actualSp)
		curSeq = prev
	}

	var writers map[int64]string
	if app.Index != nil {
		writers = app.Index.NoteWriters(ctx, actualSp)
	}

	targets := make(map[string]bool, len(chain)*2)
	nodes := make([]VaultVersionNode, 0, len(chain))
	for i := len(chain) - 1; i >= 0; i-- {
		r := chain[i]
		verNum := len(nodes) + 1
		ehShort := ""
		if len(r.Ciphertext) > 0 {
			ehShort = shortStr(strings.ToLower(core.ToHex(core.ComputeEH(r.Ciphertext))), 12)
		}
		_, why := supersedesTarget(r, actualSp)
		summary := why
		if summary == "" {
			switch {
			case r.Forgotten:
				summary = "Shredded ciphertext"
			case verNum == 1:
				summary = "Initial sealed version"
			default:
				summary = "Rotated sealed version"
			}
		}
		authorLbl := fragstore.FormatAuthorLabel(fragstore.ResolveFragmentAuthor(r, writers))
		if authorLbl == "" {
			authorLbl = "You"
		}
		targets[strings.ToLower(fmt.Sprintf("%s#%d", actualSp, r.Seq))] = true
		targets[strings.ToLower(fmt.Sprintf("%s#%d", sp, r.Seq))] = true

		nodes = append(nodes, VaultVersionNode{
			Version:     verNum,
			Space:       sp,
			Seq:         r.Seq,
			HDP:         r.HDP,
			Leaf:        r.Leaf,
			ContentHash: r.HDP,
			EHShort:     ehShort,
			Epoch:       max(r.LatticeEpoch, 1),
			AuthorLabel: authorLbl,
			Summary:     summary,
			CreatedAt:   r.CreatedAt,
			AnchorTxID:  r.AnchorTxID,
			BatchN:      r.BatchN,
			Forgotten:   r.Forgotten,
			IsActive:    r.Seq == tipSeq && !r.Forgotten && r.Class != "retraction",
		})
	}

	audit := collectMatchingVaultAudit(ctx, app, targets)
	return &VaultHistoryResult{
		OK:             true,
		Kind:           "lock",
		Space:          sp,
		TipSeq:         tipSeq,
		CurrentVersion: len(nodes),
		Versions:       nodes,
		Audit:          audit,
	}, nil
}

func humanizeVaultAuditEvent(e memindex.VaultAuditEntry) string {
	switch e.Event {
	case "door_sealed":
		if e.Outcome == "imported_env" {
			return "Imported and sealed from .env"
		}
		return "Sealed in Vault"
	case "vault_door_rotated", "vault_item_updated":
		return "Rotated secret value"
	case "vault_ui_ram_reveal", "vault_item_read":
		return "Revealed in RAM (30s auto-hide)"
	case "door_unlock":
		if strings.HasPrefix(e.Outcome, "denied") {
			return "Blocked unauthorized unlock attempt"
		}
		return "Unlocked in RAM under Rules"
	case "vault_item_unlocked_to_disk":
		return "Restored to local Markdown folder"
	case "hall_device_revoked":
		return "Revoked device and rotated Vault key epoch"
	case "vault_item_shredded", "vault_door_shredded":
		return "Permanently shredded"
	default:
		return strings.ReplaceAll(e.Event, "_", " ")
	}
}

func auditMatchesTargets(target string, want map[string]bool) bool {
	tLow := strings.ToLower(strings.TrimSpace(target))
	if tLow == "" {
		return false
	}
	if want[tLow] {
		return true
	}
	for k := range want {
		if k != "" && (strings.Contains(tLow, k+"->") || strings.HasSuffix(tLow, "->"+k) || strings.HasPrefix(tLow, k+" ")) {
			return true
		}
	}
	return false
}

func collectMatchingVaultAudit(ctx context.Context, app *service.App, targets map[string]bool) []VaultAuditItem {
	if app == nil || app.Index == nil || len(targets) == 0 {
		return nil
	}
	entries, err := app.Index.ListVaultAudit(ctx, "", 120)
	if err != nil || len(entries) == 0 {
		return nil
	}
	var out []VaultAuditItem
	for _, e := range entries {
		if !auditMatchesTargets(e.Target, targets) {
			continue
		}
		actor := fragstore.FormatAuthorLabel(e.Actor)
		if actor == "" || strings.EqualFold(e.Actor, "owner") {
			actor = "You"
		}
		out = append(out, VaultAuditItem{
			Event:       e.Event,
			Label:       humanizeVaultAuditEvent(e),
			ActorLabel:  actor,
			Outcome:     e.Outcome,
			Fingerprint: shortStr(e.Fingerprint, 12),
			CreatedAt:   e.TimeUnix,
		})
		if len(out) >= 20 {
			break
		}
	}
	return out
}

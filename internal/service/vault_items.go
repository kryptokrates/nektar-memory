package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/natefinch/atomic"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"

	"github.com/kryptokrates/nektar-memory/internal/mdsync"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

// LockedVaultItem describes a Vault Access Level encrypted fragment or siphoned locked block.
type LockedVaultItem struct {
	Space           string `json:"space"`
	Seq             int64  `json:"seq"`
	Path            string `json:"path,omitempty"`
	EHShort         string `json:"ehShort"`
	CreatedAt       int64  `json:"createdAt"`
	Text            string `json:"text,omitempty"`
	AttachedVault   string `json:"attachedVault,omitempty"`
	DiskRelPath     string `json:"diskRelPath,omitempty"`
	HasDiskStub     bool   `json:"hasDiskStub"`
	CanUnlockToDisk bool   `json:"canUnlockToDisk"`
}

// UnlockVaultItemResult reports where a locked item was restored as plain Markdown on disk.
type UnlockVaultItemResult struct {
	Space               string `json:"space"`
	Seq                 int64  `json:"seq"`
	DiskPath            string `json:"diskPath"`
	DiskRelPath         string `json:"diskRelPath"`
	Mode                string `json:"mode"` // "inline_stub" | "new_file"
	DiskUnlockCount     int    `json:"diskUnlockCount,omitempty"`
	RepeatUnlockWarning string `json:"repeatUnlockWarning,omitempty"`
}

type diskStubMatch struct {
	vaultDir string
	absPath  string
	relPath  string
	rawBytes []byte
	stub     mdsync.LockedStub
}

// ListLockedItems returns metadata (no plaintext) for active Vault Access Level items in space (or all spaces if empty).
func (a *App) ListLockedItems(ctx context.Context, space string) ([]LockedVaultItem, error) {
	if a == nil || a.Engine == nil {
		return nil, errors.New("vault: service unavailable")
	}
	spaces, err := a.resolveLockedSpaces(ctx, space)
	if err != nil {
		return nil, err
	}
	out := make([]LockedVaultItem, 0)
	for _, sp := range spaces {
		out = append(out, a.lockedItemsInSpace(ctx, sp)...)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt > out[j].CreatedAt
		}
		if out[i].Space != out[j].Space {
			return out[i].Space < out[j].Space
		}
		return out[i].Seq > out[j].Seq
	})
	return out, nil
}

func (a *App) resolveLockedSpaces(ctx context.Context, space string) ([]string, error) {
	if clean := strings.TrimSpace(space); clean != "" {
		return []string{clean}, nil
	}
	repos, err := a.Engine.ListRepos(ctx)
	if err != nil {
		return nil, err
	}
	spaces := make([]string, 0, len(repos))
	for _, r := range repos {
		if strings.TrimSpace(r.Repo) != "" {
			spaces = append(spaces, r.Repo)
		}
	}
	return spaces, nil
}

func (a *App) lockedItemsInSpace(_ context.Context, sp string) []LockedVaultItem {
	if a.DB == nil {
		return nil
	}
	frags, err := a.DB.ListFragments(sp)
	if err != nil || len(frags) == 0 {
		return nil
	}
	sup := a.Engine.CollectSupersededSeqs(sp)
	out := make([]LockedVaultItem, 0)
	for _, rec := range frags {
		if rec.Forgotten || rec.Level < memengine.LockedNoteLevel || rec.Class == "retraction" || sup[rec.Seq] > 0 {
			continue
		}
		ehShort := ""
		if len(rec.Ciphertext) > 0 {
			eh := strings.ToLower(core.ToHex(core.ComputeEH(rec.Ciphertext)))
			if len(eh) > 8 {
				ehShort = eh[:8]
			}
		}
		out = append(out, LockedVaultItem{
			Space:     sp,
			Seq:       rec.Seq,
			Path:      rec.Path,
			EHShort:   ehShort,
			CreatedAt: rec.CreatedAt,
		})
	}
	return out
}

// ReadLockedItem decrypts a single Vault Access Level item for the local owner and locates any matching disk stub.
func (a *App) ReadLockedItem(ctx context.Context, space string, seq int64) (*LockedVaultItem, error) {
	if a == nil || a.Engine == nil || a.DB == nil {
		return nil, errors.New("vault: service unavailable")
	}
	sp := strings.TrimSpace(space)
	if sp == "" || seq <= 0 {
		return nil, errors.New("vault: space and positive seq are required")
	}
	rec, err := a.DB.GetFragment(sp, seq)
	if err != nil {
		return nil, fmt.Errorf("vault: item %s#%d not found: %w", sp, seq, err)
	}
	if rec.Forgotten {
		return nil, fmt.Errorf("vault: item %s#%d was deleted", sp, seq)
	}
	if rec.Level < memengine.LockedNoteLevel {
		return nil, fmt.Errorf("vault: item %s#%d is not a locked vault secret", sp, seq)
	}
	if a.Judge != nil && a.Judge.PolicyGateEnabled() {
		if _, gErr := a.Judge.CheckPolicyGate(ctx, "unseal", "owner", sp, rec.Path); gErr != nil {
			return nil, gErr
		}
	}
	plain, ok := a.Engine.OpenLocalFragmentPreview(ctx, rec)
	if !ok {
		return nil, fmt.Errorf("vault: failed to decrypt %s#%d", sp, seq)
	}
	ehShort := ""
	if len(rec.Ciphertext) > 0 {
		eh := strings.ToLower(core.ToHex(core.ComputeEH(rec.Ciphertext)))
		if len(eh) > 8 {
			ehShort = eh[:8]
		}
	}

	item := &LockedVaultItem{
		Space:     sp,
		Seq:       seq,
		Path:      rec.Path,
		EHShort:   ehShort,
		CreatedAt: rec.CreatedAt,
		Text:      plain,
	}
	if m := a.findDiskStubForItem(sp, seq); m != nil {
		item.AttachedVault = m.vaultDir
		item.DiskRelPath = m.relPath
		item.HasDiskStub = true
		item.CanUnlockToDisk = true
	} else if vDir, rel := a.findUnlockTargetVaultForPath(sp, rec.Path); vDir != "" {
		item.AttachedVault = vDir
		item.DiskRelPath = rel
		item.CanUnlockToDisk = rel != ""
	}

	if a.Index != nil {
		_ = a.Index.RecordAccess(ctx, memindex.AccessLogRecord{
			Client: "local-browser",
			Op:     "read",
			Shard:  sp,
			Seq:    seq,
			Tool:   "vault_viewer",
		})
		_ = a.Index.RecordVaultAudit(ctx, memindex.VaultAuditEntry{
			Event:       "vault_item_read",
			Actor:       "owner",
			Space:       sp,
			Target:      fmt.Sprintf("%s#%d", sp, seq),
			Outcome:     "in_ram",
			Fingerprint: ehShort,
		})
	}
	return item, nil
}

// UpdateLockedItem saves edited plaintext as a new Vault Access Level encrypted revision and updates any
// matching `[!LOCKED]` stub in a materialized directory so the disk file never holds plaintext.
func (a *App) UpdateLockedItem(ctx context.Context, space string, seq int64, newText string) (*LockedVaultItem, error) {
	if a == nil || a.Engine == nil || a.DB == nil {
		return nil, errors.New("vault: service unavailable")
	}
	sp := strings.TrimSpace(space)
	trimmedText := strings.TrimSpace(newText)
	if sp == "" || seq <= 0 {
		return nil, errors.New("vault: space and positive seq are required")
	}
	if trimmedText == "" {
		return nil, errors.New("vault: content cannot be empty")
	}
	oldRec, err := a.DB.GetFragment(sp, seq)
	if err != nil {
		return nil, fmt.Errorf("vault: item %s#%d not found: %w", sp, seq, err)
	}
	if oldRec.Level < memengine.LockedNoteLevel {
		return nil, fmt.Errorf("vault: item %s#%d is not a locked vault secret", sp, seq)
	}
	if a.Judge != nil && a.Judge.PolicyGateEnabled() {
		if _, gErr := a.Judge.CheckPolicyGate(ctx, "write", "owner", sp, oldRec.Path); gErr != nil {
			return nil, gErr
		}
	}

	match := a.findDiskStubForItem(sp, seq)
	res, err := a.Remember(ctx, "owner", memengine.RememberInput{
		Shard:      sp,
		Branch:     "main",
		Path:       oldRec.Path,
		Text:       trimmedText,
		Level:      memengine.LockedNoteLevel,
		Supersedes: seq,
	})
	if err != nil {
		return nil, fmt.Errorf("vault: encrypt updated item: %w", err)
	}

	newEH := ""
	if newRec, gErr := a.DB.GetFragment(sp, res.Seq); gErr == nil && len(newRec.Ciphertext) > 0 {
		newEH = strings.ToLower(core.ToHex(core.ComputeEH(newRec.Ciphertext)))
	}
	if match != nil {
		newStub := mdsync.FormatLockedStub(sp, res.Seq, newEH)
		updatedBytes := mdsync.ApplyStubReplacements(match.rawBytes, []mdsync.StubReplacement{{
			StartByte:   match.stub.StartByte,
			EndByte:     match.stub.EndByte,
			Replacement: newStub,
		}})
		if wErr := atomic.WriteFile(match.absPath, bytes.NewReader(updatedBytes)); wErr != nil {
			return nil, fmt.Errorf("vault: update disk stub in %s: %w", match.relPath, wErr)
		}
	}

	if a.Index != nil {
		_ = a.Index.RecordAccess(ctx, memindex.AccessLogRecord{
			Client: "local-browser",
			Op:     "write",
			Shard:  sp,
			Seq:    res.Seq,
			Tool:   "vault_viewer",
		})
		_ = a.Index.RecordVaultAudit(ctx, memindex.VaultAuditEntry{
			Event:       "vault_item_updated",
			Actor:       "owner",
			Space:       sp,
			Target:      fmt.Sprintf("%s#%d->#%d", sp, seq, res.Seq),
			Outcome:     "resealed",
			Fingerprint: newEH,
		})
	}
	return a.ReadLockedItem(ctx, sp, res.Seq)
}

// UnlockItemToDisk restores a single locked item as plain Markdown in a materialized directory
// (without the `[!LOCK]` wrapper so it stays unlocked and editable on disk).
func (a *App) UnlockItemToDisk(ctx context.Context, space string, seq int64) (*UnlockVaultItemResult, error) {
	if a == nil || a.Engine == nil || a.DB == nil {
		return nil, errors.New("vault: service unavailable")
	}
	sp := strings.TrimSpace(space)
	if sp == "" || seq <= 0 {
		return nil, errors.New("vault: space and positive seq are required")
	}
	rec, err := a.DB.GetFragment(sp, seq)
	if err != nil {
		return nil, fmt.Errorf("vault: item %s#%d not found: %w", sp, seq, err)
	}
	if rec.Level < memengine.LockedNoteLevel {
		return nil, fmt.Errorf("vault: item %s#%d is not locked", sp, seq)
	}
	if a.Judge != nil && a.Judge.PolicyGateEnabled() {
		if _, gErr := a.Judge.CheckPolicyGate(ctx, "unseal", "owner", sp, rec.Path); gErr != nil {
			return nil, gErr
		}
	}
	plain, ok := a.Engine.OpenLocalFragmentPreview(ctx, rec)
	if !ok {
		return nil, fmt.Errorf("vault: failed to decrypt %s#%d", sp, seq)
	}
	plainBody := strings.TrimSpace(strings.ReplaceAll(plain, "\r\n", "\n")) + "\n"

	// Case A: inline `[!LOCKED]` stub in a materialized directory file -> replace stub with plain Markdown.
	if match := a.findDiskStubForItem(sp, seq); match != nil {
		restored := mdsync.ApplyStubReplacements(match.rawBytes, []mdsync.StubReplacement{{
			StartByte:   match.stub.StartByte,
			EndByte:     match.stub.EndByte,
			Replacement: plainBody,
		}})
		if wErr := atomic.WriteFile(match.absPath, bytes.NewReader(restored)); wErr != nil {
			return nil, fmt.Errorf("vault: write unlocked markdown to %s: %w", match.relPath, wErr)
		}
		var unlockCount int
		var warn string
		if a.Index != nil {
			_ = a.Index.RecordAccess(ctx, memindex.AccessLogRecord{
				Client: "local-browser",
				Op:     "unseal",
				Shard:  sp,
				Seq:    seq,
				Tool:   "vault_viewer",
			})
			unlockCount, _ = a.Index.IncrementDiskUnlockCount(ctx, sp, seq)
			if unlockCount > 1 {
				warn = fmt.Sprintf("Unlocked to plaintext disk %d times — prefer viewing in-RAM in Obsidian or sealing runtime keys as Secret Doors.", unlockCount)
			}
			_ = a.Index.RecordVaultAudit(ctx, memindex.VaultAuditEntry{
				Event:   "vault_item_unlocked_to_disk",
				Actor:   "owner",
				Space:   sp,
				Target:  fmt.Sprintf("%s#%d (%s)", sp, seq, match.relPath),
				Outcome: fmt.Sprintf("inline_stub_count_%d", unlockCount),
			})
		}
		return &UnlockVaultItemResult{
			Space:               sp,
			Seq:                 seq,
			DiskPath:            match.absPath,
			DiskRelPath:         match.relPath,
			Mode:                "inline_stub",
			DiskUnlockCount:     unlockCount,
			RepeatUnlockWarning: warn,
		}, nil
	}

	// Case B: diskless whole-file locked note -> write to the attached vault's clean relative `.md` path.
	vDir, cleanRel := a.findUnlockTargetVaultForPath(sp, rec.Path)
	if vDir == "" || cleanRel == "" {
		return nil, errors.New("vault: no materialized directory found for this space — run `nektar-memory materialize <dir>` first")
	}
	dstPath := filepath.Join(vDir, filepath.FromSlash(cleanRel))
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil { //nolint:gosec // user-materialized directory
		return nil, fmt.Errorf("vault: prepare folder for %s: %w", cleanRel, err)
	}
	if err := atomic.WriteFile(dstPath, bytes.NewReader([]byte(plainBody))); err != nil {
		return nil, fmt.Errorf("vault: write unlocked note %s: %w", cleanRel, err)
	}
	var unlockCount int
	var warn string
	if a.Index != nil {
		_ = a.Index.RecordAccess(ctx, memindex.AccessLogRecord{
			Client: "local-browser",
			Op:     "unseal",
			Shard:  sp,
			Seq:    seq,
			Tool:   "vault_viewer",
		})
		unlockCount, _ = a.Index.IncrementDiskUnlockCount(ctx, sp, seq)
		if unlockCount > 1 {
			warn = fmt.Sprintf("Unlocked to plaintext disk %d times — prefer viewing in-RAM in Obsidian or sealing runtime keys as Secret Doors.", unlockCount)
		}
		_ = a.Index.RecordVaultAudit(ctx, memindex.VaultAuditEntry{
			Event:   "vault_item_unlocked_to_disk",
			Actor:   "owner",
			Space:   sp,
			Target:  fmt.Sprintf("%s#%d (%s)", sp, seq, cleanRel),
			Outcome: fmt.Sprintf("new_file_count_%d", unlockCount),
		})
	}
	return &UnlockVaultItemResult{
		Space:               sp,
		Seq:                 seq,
		DiskPath:            dstPath,
		DiskRelPath:         cleanRel,
		Mode:                "new_file",
		DiskUnlockCount:     unlockCount,
		RepeatUnlockWarning: warn,
	}, nil
}

func (a *App) findDiskStubForItem(space string, seq int64) *diskStubMatch {
	for _, dirPath := range a.loadMaterializedDirs(space) {
		if found := scanVaultDirForStub(dirPath, space, seq); found != nil {
			return found
		}
	}
	return nil
}

func scanVaultDirForStub(vaultDir, space string, seq int64) *diskStubMatch {
	var found *diskStubMatch
	_ = filepath.WalkDir(vaultDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return filepath.SkipDir
		}
		if found != nil {
			return filepath.SkipAll
		}
		if d.IsDir() {
			if shouldSkipVaultSubdir(vaultDir, p, d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(strings.ToLower(d.Name()), ".md") {
			return nil
		}
		if m := matchMarkdownFileForStub(vaultDir, p, space, seq); m != nil {
			found = m
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

func shouldSkipVaultSubdir(root, dirPath, name string) bool {
	if dirPath == root {
		return false
	}
	low := strings.ToLower(name)
	return strings.HasPrefix(low, ".") || low == "_nektar" || low == "node_modules"
}

func matchMarkdownFileForStub(vaultDir, filePath, space string, seq int64) *diskStubMatch {
	raw, err := os.ReadFile(filePath) //nolint:gosec // materialized markdown file
	if err != nil {
		return nil
	}
	rel, err := filepath.Rel(vaultDir, filePath)
	if err != nil {
		return nil
	}
	relSlash := filepath.ToSlash(rel)
	plan := mdsync.ParseMarkdownPlan(relSlash, raw)
	for _, st := range plan.LockedStubs {
		if strings.EqualFold(st.Memory, space) && st.Seq == seq {
			return &diskStubMatch{
				vaultDir: vaultDir,
				absPath:  filePath,
				relPath:  relSlash,
				rawBytes: raw,
				stub:     st,
			}
		}
	}
	return nil
}

func (a *App) findUnlockTargetVaultForPath(space, recPath string) (string, string) {
	basePath := strings.TrimSpace(recPath)
	if idx := strings.IndexByte(basePath, '#'); idx > 0 {
		basePath = basePath[:idx]
	}
	cleanRel := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(basePath)), "./")
	cleanRel = strings.TrimPrefix(cleanRel, "/")
	validRel := cleanRel != "" && !strings.Contains(cleanRel, "..")
	dirs := a.loadMaterializedDirs(space)
	if len(dirs) == 0 {
		return "", ""
	}
	if validRel {
		return dirs[len(dirs)-1], cleanRel
	}
	return dirs[len(dirs)-1], ""
}

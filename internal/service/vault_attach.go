package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/natefinch/atomic"

	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/mdsync"
)

const attachedVaultsKVKey = "attached_vaults_v1"

// AttachedVault binds a local Markdown/Obsidian folder to a Nektar Memory Space with a live fsnotify watcher.
type AttachedVault struct {
	Path       string `json:"path"`
	Space      string `json:"space"`
	Branch     string `json:"branch"`
	AttachedAt int64  `json:"attachedAt"`
	Watching   bool   `json:"watching,omitempty"`
}

// AttachVaultResult summarizes the initial sync and rule-mirror status when attaching a local vault folder.
type AttachVaultResult struct {
	Vault          AttachedVault      `json:"vault"`
	Sync           *mdsync.SyncReport `json:"sync,omitempty"`
	ProjectedFiles int                `json:"projectedFiles"`
	RulesMirror    string             `json:"rulesMirror,omitempty"`
}

func (a *App) loadAttachedVaultsRaw() []AttachedVault {
	if a == nil || a.DB == nil {
		return nil
	}
	var list []AttachedVault
	_, _ = a.DB.GetJSON(attachedVaultsKVKey, &list)
	return list
}

func (a *App) saveAttachedVaultsRaw(list []AttachedVault) error {
	if a == nil || a.DB == nil {
		return nil
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].Path < list[j].Path
	})
	return a.DB.SetJSON(attachedVaultsKVKey, list)
}

// ListAttachedVaults returns all attached Markdown/Obsidian vault directories and their live watcher state.
func (a *App) ListAttachedVaults() []AttachedVault {
	raw := a.loadAttachedVaultsRaw()
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]AttachedVault, 0, len(raw))
	for _, v := range raw {
		_, active := a.watches[vaultWatchKey(v.Path)]
		v.Watching = active
		out = append(out, v)
	}
	return out
}

func vaultWatchKey(absPath string) string {
	return "vault:" + filepath.Clean(absPath)
}

// AttachVault connects a local folder (such as an Obsidian vault) to a Nektar Space, runs an initial 2-way sync,
// starts a persistent background fsnotify watcher, and renders the read-only `<vault>/_nektar/ACTIVE_RULES.md` view.
func (a *App) AttachVault(ctx context.Context, rootDir, space string) (*AttachVaultResult, error) {
	if a == nil || a.Engine == nil {
		return nil, errors.New("vault: service unavailable")
	}
	trimmed := strings.TrimSpace(rootDir)
	if trimmed == "" {
		return nil, errors.New("vault: folder path is required")
	}
	absDir, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, fmt.Errorf("vault: resolve path: %w", err)
	}
	info, err := os.Stat(absDir)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("vault: %s is not an existing directory", absDir)
	}

	sp := strings.TrimSpace(space)
	if sp == "" {
		sp = mdsync.DeriveProjectMemoryName(absDir)
	}
	if err := memengine.ValidateShardName(sp, false); err != nil {
		return nil, err
	}

	entry := AttachedVault{
		Path:       absDir,
		Space:      sp,
		Branch:     "main",
		AttachedAt: time.Now().Unix(),
	}

	existing := a.loadAttachedVaultsRaw()
	updated := make([]AttachedVault, 0, len(existing)+1)
	for _, item := range existing {
		if !strings.EqualFold(filepath.Clean(item.Path), filepath.Clean(absDir)) {
			updated = append(updated, item)
		}
	}
	updated = append(updated, entry)
	if err := a.saveAttachedVaultsRaw(updated); err != nil {
		return nil, fmt.Errorf("vault: persist binding: %w", err)
	}

	rep, err := a.startVaultWatcher(ctx, entry)
	if err != nil {
		return nil, err
	}
	projected := a.ProjectSpaceToVaultDir(ctx, sp, absDir)
	mirrorPath, _ := a.writeVaultRulesMirror(ctx, absDir)
	entry.Watching = true
	return &AttachVaultResult{
		Vault:          entry,
		Sync:           rep,
		ProjectedFiles: projected,
		RulesMirror:    mirrorPath,
	}, nil
}

// DetachVault stops watching a previously attached folder (matched by folder path or Space name) and removes its binding.
func (a *App) DetachVault(target string) (bool, error) {
	t := strings.TrimSpace(target)
	if t == "" {
		return false, errors.New("vault: path or space name is required")
	}
	absCand, _ := filepath.Abs(t)
	existing := a.loadAttachedVaultsRaw()
	kept := make([]AttachedVault, 0, len(existing))
	removed := false
	for _, item := range existing {
		matchPath := absCand != "" && strings.EqualFold(filepath.Clean(item.Path), filepath.Clean(absCand))
		matchSpace := strings.EqualFold(item.Space, t)
		if matchPath || matchSpace {
			removed = true
			a.stopVaultWatcher(item.Path)
			continue
		}
		kept = append(kept, item)
	}
	if !removed {
		return false, nil
	}
	return true, a.saveAttachedVaultsRaw(kept)
}

func (a *App) stopVaultWatcher(absPath string) {
	key := vaultWatchKey(absPath)
	a.mu.Lock()
	cancel, ok := a.watches[key]
	if ok {
		delete(a.watches, key)
	}
	a.mu.Unlock()
	if ok && cancel != nil {
		cancel()
	}
}

func (a *App) startVaultWatcher(ctx context.Context, v AttachedVault) (*mdsync.SyncReport, error) {
	a.stopVaultWatcher(v.Path)

	eng, err := mdsync.NewEngine(mdsync.Config{
		Memory:  a.Engine,
		RootDir: v.Path,
		Repo:    v.Space,
		Branch:  "main",
		DataDir: a.DataDir,
	})
	if err != nil {
		return nil, err
	}
	rep, sErr := eng.SyncAll(ctx)
	if sErr != nil {
		return rep, sErr
	}

	watchCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stopFn, wErr := eng.StartWatcher(watchCtx, nil)
	if wErr != nil {
		cancel()
		return rep, wErr
	}

	key := vaultWatchKey(v.Path)
	a.mu.Lock()
	if prev, exists := a.watches[key]; exists && prev != nil {
		prev()
	}
	a.watches[key] = func() {
		cancel()
		_ = stopFn()
	}
	a.mu.Unlock()
	return rep, nil
}

func (a *App) resumeAttachedVaults(ctx context.Context) {
	for _, v := range a.loadAttachedVaultsRaw() {
		if info, err := os.Stat(v.Path); err == nil && info.IsDir() {
			_, _ = a.startVaultWatcher(ctx, v)
			_, _ = a.writeVaultRulesMirror(ctx, v.Path)
		}
	}
}

func isProjectableVaultRelPath(rel string) (string, bool) {
	clean := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(rel)), "./")
	clean = strings.TrimPrefix(clean, "/")
	if clean == "" || strings.Contains(clean, "..") || !strings.HasSuffix(strings.ToLower(clean), ".md") {
		return "", false
	}
	first, _, _ := strings.Cut(clean, "/")
	switch strings.ToLower(first) {
	case "_nektar", ".nektar", ".obsidian", ".trash", ".git", "node_modules":
		return "", false
	}
	return clean, true
}

func (a *App) projectNoteToAttachedVault(ctx context.Context, shard, branch, relPath, text string, level int) {
	if a == nil || level >= memengine.LockedNoteLevel {
		return
	}
	br := strings.TrimSpace(branch)
	if br != "" && br != "main" {
		return
	}
	cleanRel, ok := isProjectableVaultRelPath(relPath)
	if !ok {
		return
	}
	for _, v := range a.loadAttachedVaultsRaw() {
		if !strings.EqualFold(v.Space, shard) {
			continue
		}
		target := filepath.Join(v.Path, filepath.FromSlash(cleanRel))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil { //nolint:gosec // user workspace markdown dir
			continue
		}
		body := text
		if !strings.HasSuffix(body, "\n") {
			body += "\n"
		}
		_ = atomic.WriteFile(target, bytes.NewReader([]byte(body)))
		if eng, err := mdsync.NewEngine(mdsync.Config{
			Memory:  a.Engine,
			RootDir: v.Path,
			Repo:    v.Space,
			Branch:  "main",
			DataDir: a.DataDir,
		}); err == nil {
			_, _ = eng.SyncFile(ctx, target)
		}
	}
}

// ProjectSpaceToAttachedVault projects active non-locked `main`-branch `.md` notes onto any attached vault for shard.
func (a *App) ProjectSpaceToAttachedVault(ctx context.Context, shard string) int {
	total := 0
	for _, v := range a.loadAttachedVaultsRaw() {
		if strings.EqualFold(v.Space, shard) {
			total += a.ProjectSpaceToVaultDir(ctx, shard, v.Path)
		}
	}
	return total
}

// ProjectSpaceToVaultDir ensures non-locked `main`-branch `.md` notes exist as files inside vaultDir.
func (a *App) ProjectSpaceToVaultDir(ctx context.Context, shard, vaultDir string) int {
	if a == nil || a.Engine == nil {
		return 0
	}
	items, err := a.Engine.Recall(ctx, memengine.RecallInput{
		Shard:                shard,
		Branch:               "main",
		Limit:                500,
		AllowUnanchoredDraft: true,
		Principal:            guard.Principal{Type: "Agent", ID: "vault-projector", Level: memengine.DefaultPrivateNoteLevel},
	})
	if err != nil {
		return 0
	}
	written := 0
	for _, item := range items {
		if item.Level >= memengine.LockedNoteLevel {
			continue
		}
		cleanRel, ok := isProjectableVaultRelPath(item.Path)
		if !ok {
			continue
		}
		target := filepath.Join(vaultDir, filepath.FromSlash(cleanRel))
		if _, sErr := os.Stat(target); sErr == nil {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil { //nolint:gosec // user workspace markdown dir
			continue
		}
		body := item.Text
		if !strings.HasSuffix(body, "\n") {
			body += "\n"
		}
		if err := atomic.WriteFile(target, bytes.NewReader([]byte(body))); err == nil {
			written++
		}
	}
	return written
}

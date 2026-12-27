package dock

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

const maxRetainedDockSnapshots = 16

var dockSnapshotSeq atomic.Uint64

// DockSnapshotEntry records the pre-mutation state of one client config, hook, or skill file.
type DockSnapshotEntry struct {
	Path     string `json:"path"`
	Existed  bool   `json:"existed"`
	Mode     uint32 `json:"mode,omitempty"`
	BlobFile string `json:"blobFile,omitempty"`
}

// DockSnapshotManifest describes an atomic pre-dock backup under ~/.nektar-memory/dock-backups/<id>/.
type DockSnapshotManifest struct {
	ID              string              `json:"id"`
	CreatedAtUnixMs int64               `json:"createdAtUnixMs"`
	Entries         []DockSnapshotEntry `json:"entries"`
}

type capturedDockFile struct {
	path    string
	existed bool
	mode    os.FileMode
	data    []byte
}

type dockBackupSession struct {
	home  string
	dry   bool
	seen  map[string]bool
	files []capturedDockFile
}

func dockBackupsRoot(home string) string {
	return filepath.Join(home, ".nektar-memory", "dock-backups")
}

func beginDockBackup(home string, dry bool) *dockBackupSession {
	return &dockBackupSession{
		home: strings.TrimSpace(home),
		dry:  dry,
		seen: make(map[string]bool),
	}
}

func (s *dockBackupSession) capturePath(p string) {
	if s == nil || s.dry || strings.TrimSpace(p) == "" {
		return
	}
	clean := filepath.Clean(p)
	if s.seen[clean] {
		return
	}
	s.seen[clean] = true
	st, err := os.Stat(clean)
	if err == nil && !st.IsDir() {
		raw, rErr := os.ReadFile(clean)
		if rErr == nil {
			s.files = append(s.files, capturedDockFile{
				path:    clean,
				existed: true,
				mode:    st.Mode().Perm(),
				data:    raw,
			})
		}
		return
	}
	if errors.Is(err, os.ErrNotExist) {
		s.files = append(s.files, capturedDockFile{path: clean, existed: false})
	}
}

func (s *dockBackupSession) captureSpec(home string, t TargetSpec) {
	if s == nil || s.dry {
		return
	}
	s.capturePath(t.Path)
	if t.UniversalSkill {
		s.capturePath(filepath.Join(home, ".agents", "skills", "nektar-memory", "SKILL.md"))
	}
	switch t.ID {
	case "claude":
		s.capturePath(filepath.Join(home, ".claude", "settings.json"))
		s.capturePath(filepath.Join(home, ".claude", "skills", "nektar-memory", "SKILL.md"))
	case "cursor":
		s.capturePath(filepath.Join(home, ".cursor", "hooks.json"))
		s.capturePath(filepath.Join(home, ".cursor", "rules", "nektar-memory.mdc"))
	case "codex":
		s.capturePath(filepath.Join(home, ".codex", "hooks.json"))
		s.capturePath(filepath.Join(home, ".codex", "skills", "nektar-memory", "SKILL.md"))
	case "antigravity":
		agyDir := filepath.Dir(t.Path)
		s.capturePath(filepath.Join(agyDir, "hooks.json"))
		s.capturePath(filepath.Join(agyDir, "skills", "nektar-memory", "SKILL.md"))
		s.capturePath(filepath.Join(home, ".gemini", "antigravity", "mcp_config.json"))
		s.capturePath(filepath.Join(home, ".gemini", "antigravity", "skills", "nektar-memory", "SKILL.md"))
	case "continue":
		s.capturePath(filepath.Join(home, ".continue", "mcpServers", "nektar.json"))
	case "hermes":
		s.capturePath(filepath.Join(filepath.Dir(t.Path), "shell-hooks-allowlist.json"))
		s.capturePath(filepath.Join(filepath.Dir(t.Path), "skills", "nektar-memory", "SKILL.md"))
	case "openclaw":
		s.capturePath(filepath.Join(filepath.Dir(t.Path), "skills", "nektar-memory", "SKILL.md"))
	}
}

func (s *dockBackupSession) commit() (string, error) {
	if s == nil || s.dry || s.home == "" || len(s.files) == 0 {
		return "", nil
	}
	var mutated []capturedDockFile
	for _, f := range s.files {
		nowRaw, err := os.ReadFile(f.path)
		nowExists := err == nil
		if nowExists != f.existed || (nowExists && !bytes.Equal(nowRaw, f.data)) {
			mutated = append(mutated, f)
		}
	}
	if len(mutated) == 0 {
		return "", nil
	}
	return writeDockSnapshot(s.home, mutated)
}

// SnapshotBeforeDock immediately writes a pre-mutation backup snapshot for explicit file paths.
func SnapshotBeforeDock(home string, paths []string, dry bool) (string, error) {
	home = strings.TrimSpace(home)
	if dry || home == "" || len(paths) == 0 {
		return "", nil
	}
	sess := beginDockBackup(home, false)
	for _, p := range paths {
		sess.capturePath(p)
	}
	if len(sess.files) == 0 {
		return "", nil
	}
	return writeDockSnapshot(home, sess.files)
}

func writeDockSnapshot(home string, files []capturedDockFile) (string, error) {
	nowMs := time.Now().UnixMilli()
	seq := dockSnapshotSeq.Add(1)
	id := fmt.Sprintf("%013d-%04d", nowMs, seq%10000)
	snapDir := filepath.Join(dockBackupsRoot(home), id)
	blobsDir := filepath.Join(snapDir, "blobs")
	if err := os.MkdirAll(blobsDir, 0o700); err != nil {
		return "", err
	}
	manifest := DockSnapshotManifest{
		ID:              id,
		CreatedAtUnixMs: nowMs,
		Entries:         make([]DockSnapshotEntry, 0, len(files)),
	}
	for i, f := range files {
		entry := DockSnapshotEntry{
			Path:    f.path,
			Existed: f.existed,
		}
		if f.existed {
			mode := f.mode
			if mode == 0 {
				mode = 0o600
			}
			entry.Mode = uint32(mode)
			sum := sha256.Sum256(f.data)
			relBlob := filepath.ToSlash(filepath.Join("blobs", fmt.Sprintf("%03d_%s.bak", i, hex.EncodeToString(sum[:6]))))
			if err := writeFileAtomic(filepath.Join(snapDir, filepath.FromSlash(relBlob)), f.data, 0o600); err != nil {
				return "", err
			}
			entry.BlobFile = relBlob
		}
		manifest.Entries = append(manifest.Entries, entry)
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", err
	}
	if err := writeFileAtomic(filepath.Join(snapDir, "manifest.json"), append(raw, '\n'), 0o600); err != nil {
		return "", err
	}
	pruneOldDockSnapshots(home)
	return snapDir, nil
}

func pruneOldDockSnapshots(home string) {
	root := dockBackupsRoot(home)
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) <= maxRetainedDockSnapshots {
		return
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	sort.Strings(dirs)
	for i := 0; i < len(dirs)-maxRetainedDockSnapshots; i++ {
		_ = os.RemoveAll(filepath.Join(root, dirs[i]))
	}
}

// RestoreLatestDockSnapshot rolls back the most recent dock mutation snapshot and pops it from the undo stack.
func RestoreLatestDockSnapshot(home string) ([]string, error) {
	home = strings.TrimSpace(home)
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	root := dockBackupsRoot(home)
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("dock: no backup snapshots found: %w", err)
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() && fileExists(filepath.Join(root, e.Name(), "manifest.json")) {
			dirs = append(dirs, e.Name())
		}
	}
	if len(dirs) == 0 {
		return nil, errors.New("dock: no backup snapshots available")
	}
	sort.Strings(dirs)
	latestDir := filepath.Join(root, dirs[len(dirs)-1])
	raw, err := os.ReadFile(filepath.Join(latestDir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var manifest DockSnapshotManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, err
	}
	restored := make([]string, 0, len(manifest.Entries))
	for _, e := range manifest.Entries {
		if strings.TrimSpace(e.Path) == "" {
			continue
		}
		if !e.Existed {
			_ = os.Remove(e.Path)
			restored = append(restored, e.Path)
			continue
		}
		blobPath := filepath.Join(latestDir, filepath.FromSlash(e.BlobFile))
		data, rErr := os.ReadFile(blobPath)
		if rErr != nil {
			return restored, rErr
		}
		mode := os.FileMode(e.Mode)
		if mode == 0 {
			mode = 0o600
		}
		if wErr := writeFileAtomic(e.Path, data, mode); wErr != nil {
			return restored, wErr
		}
		restored = append(restored, e.Path)
	}
	_ = os.RemoveAll(latestDir)
	return restored, nil
}

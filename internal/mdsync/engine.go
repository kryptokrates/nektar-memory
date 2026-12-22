package mdsync

import (
	"errors"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	memory "github.com/kryptokrates/nektar-core/memengine"
)

const (
	// DefaultSharedSectionLevel (25 = Working Memory) makes workspace `.md` sections readable by docked local apps.
	DefaultSharedSectionLevel = 25
	// OnlyMeVaultLevel (80 = Locked Vault) seals siphoned `[!LOCK]` blocks into the personal CLKA vault.
	OnlyMeVaultLevel = 80
)

// ErrOperatorRequiredForUnseal is returned when a non-operator principal attempts to unseal `[!LOCKED]` stubs onto disk.
var ErrOperatorRequiredForUnseal = errors.New("mdsync: owner clearance required to unseal Locked Vault stubs to disk")

var reSanitizeRepoSlug = regexp.MustCompile(`[^a-z0-9_-]+`)

// DeriveProjectMemoryName maps a project directory basename to a clean Nektar Memory slug (`1 project = 1 Memory`).
func DeriveProjectMemoryName(absRoot string) string {
	base := strings.ToLower(strings.TrimSpace(filepath.Base(absRoot)))
	base = reSanitizeRepoSlug.ReplaceAllString(base, "-")
	base = strings.Trim(base, "-_")
	if base == "" || base == "." || memory.IsSystemShard(base) {
		return "plan"
	}
	if len(base) > 48 {
		base = base[:48]
	}
	return base
}

// DiscoverPlanFiles finds Markdown planning files inside rootDir, skipping build/VCS vendor directories.
func DiscoverPlanFiles(rootDir string) ([]string, error) {
	var files []string
	skipDirs := map[string]bool{
		".git": true, "node_modules": true, "vendor": true, ".nektar": true,
		"_nektar": true, ".obsidian": true, ".trash": true,
		"dist": true, "build": true, "ui_dist": true, ".backup-tmp": true,
	}
	err := filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil //nolint:nilerr // best-effort discovery skips unreadable entries
		}
		if d.IsDir() {
			if p != rootDir && skipDirs[strings.ToLower(d.Name())] {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext == ".md" || ext == ".mdx" {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

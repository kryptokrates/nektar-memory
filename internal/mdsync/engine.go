package mdsync

import (
	"path/filepath"
	"regexp"
	"strings"

	memory "github.com/kryptokrates/nektar-core/memengine"
)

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

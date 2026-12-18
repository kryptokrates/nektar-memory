package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/memrepo"
)

const maxDiffPreviewBytes = 4096

// SpaceBranchInfo summarizes one Git branch in a Space.
type SpaceBranchInfo struct {
	Branch     string `json:"branch"`
	HeadCommit string `json:"headCommit"`
	UpdatedAt  int64  `json:"updatedAt,omitempty"`
}

// SpaceFileView holds the exact decrypted content of one file at a Space branch or commit.
type SpaceFileView struct {
	Space      string `json:"space"`
	Branch     string `json:"branch,omitempty"`
	CommitHash string `json:"commitHash,omitempty"`
	Path       string `json:"path"`
	Level      int    `json:"level"`
	Size       int64  `json:"size"`
	MediaType  string `json:"mediaType,omitempty"`
	Text       string `json:"text"`
}

// SpaceDiffEntry extends memrepo.TreeDiffEntry with human-readable text diff hunks for text files.
type SpaceDiffEntry struct {
	memrepo.TreeDiffEntry
	DiffText  string `json:"diffText,omitempty"`
	OldText   string `json:"oldText,omitempty"`
	NewText   string `json:"newText,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

// ListSpaceBranches lists all Git branches and head commit hashes in space.
func (a *App) ListSpaceBranches(space string) ([]SpaceBranchInfo, error) {
	sp := strings.TrimSpace(space)
	if sp == "" {
		return nil, errors.New("service: space is required")
	}
	rows, err := a.DB.ListMemBranches(sp)
	if err != nil {
		return nil, err
	}
	out := make([]SpaceBranchInfo, 0, len(rows))
	for _, r := range rows {
		out = append(out, SpaceBranchInfo{
			Branch:     r.Branch,
			HeadCommit: r.HeadCommit,
			UpdatedAt:  r.UpdatedAt,
		})
	}
	return out, nil
}

// ReadSpaceFile reads the exact file at relPath from the Space's branch head or historical commit ref.
func (a *App) ReadSpaceFile(ctx context.Context, space, branch, atCommit, relPath string, includeLocked bool) (*SpaceFileView, error) {
	sp := strings.TrimSpace(space)
	if sp == "" {
		return nil, errors.New("service: space is required")
	}
	normPath, err := memrepo.NormalizePath(relPath)
	if err != nil {
		return nil, fmt.Errorf("service: invalid path %q: %w", relPath, err)
	}
	br := strings.TrimSpace(branch)
	if br == "" && strings.TrimSpace(atCommit) == "" {
		br = memrepo.DefaultBranch
	}
	c, tr, blobs, err := a.Engine.RepoTree(ctx, sp, br, strings.TrimSpace(atCommit))
	if err != nil {
		return nil, err
	}
	if tr == nil {
		return nil, fmt.Errorf("service: file %q not found in %s", normPath, sp)
	}
	var targetEntry *memrepo.TreeEntry
	for i := range tr.Entries {
		if tr.Entries[i].Path == normPath {
			targetEntry = &tr.Entries[i]
			break
		}
	}
	if targetEntry == nil {
		return nil, fmt.Errorf("service: file %q not found in %s (%s)", normPath, sp, firstNonEmptyStr(atCommit, br))
	}
	b, ok := blobs[targetEntry.BlobHash]
	if !ok || b.Forgotten {
		return nil, fmt.Errorf("service: file %q has been forgotten or is unavailable", normPath)
	}
	if !includeLocked && targetEntry.Level >= memengine.LockedNoteLevel {
		return nil, fmt.Errorf("service: file %q is locked (L%d); explicit owner access required", normPath, targetEntry.Level)
	}
	plain, opened := a.Engine.OpenBlobPlaintext(ctx, b, memengine.OpenPlaintextOpts{
		Principal: memengine.OwnerPrincipal(),
	})
	if !opened {
		return nil, fmt.Errorf("service: unable to decrypt %q in %s", normPath, sp)
	}
	commitHash := ""
	if c != nil {
		commitHash = c.CommitHash
	}
	return &SpaceFileView{
		Space:      sp,
		Branch:     br,
		CommitHash: commitHash,
		Path:       normPath,
		Level:      targetEntry.Level,
		Size:       int64(len(plain)),
		MediaType:  targetEntry.MediaType,
		Text:       string(plain),
	}, nil
}

// DiffSpaceWithText runs RepoDiff(fromRef, toRef) and attaches compact readable unified text diffs
// for modified/added/removed text files (never exposing L80 locked blobs unless includeLocked is true).
func (a *App) DiffSpaceWithText(ctx context.Context, space, fromRef, toRef string, includeLocked bool) ([]SpaceDiffEntry, error) {
	sp := strings.TrimSpace(space)
	if sp == "" {
		return nil, errors.New("service: space is required")
	}
	to := strings.TrimSpace(toRef)
	if to == "" {
		to = memrepo.DefaultBranch
	}
	from := strings.TrimSpace(fromRef)

	rawDiff, err := a.Engine.RepoDiff(ctx, sp, from, to)
	if err != nil {
		return nil, err
	}
	toC, toTree, toBlobs, _ := a.Engine.RepoTree(ctx, sp, "", to)
	if from == "" && toC != nil && len(toC.Parents) > 0 {
		from = toC.Parents[0].CommitHash
	}
	var fromTree *memrepo.TreeObject
	var fromBlobs map[string]memrepo.BlobObject
	if from != "" {
		_, fromTree, fromBlobs, _ = a.Engine.RepoTree(ctx, sp, "", from)
	}

	entryLevel := func(tr *memrepo.TreeObject, p string) int {
		if tr == nil {
			return 0
		}
		for _, e := range tr.Entries {
			if e.Path == p {
				return e.Level
			}
		}
		return 0
	}
	openPreview := func(blobs map[string]memrepo.BlobObject, hash string, lvl int) (string, bool) {
		if hash == "" || blobs == nil {
			return "", false
		}
		if !includeLocked && lvl >= memengine.LockedNoteLevel {
			return "[locked L80 — omitted from diff preview]", true
		}
		b, ok := blobs[hash]
		if !ok || b.Forgotten {
			return "", false
		}
		plain, opened := a.Engine.OpenBlobPlaintext(ctx, b, memengine.OpenPlaintextOpts{
			Principal: memengine.OwnerPrincipal(),
		})
		if !opened || !utf8.Valid(plain) {
			return "", false
		}
		return string(plain), true
	}

	out := make([]SpaceDiffEntry, 0, len(rawDiff))
	for _, d := range rawDiff {
		item := SpaceDiffEntry{TreeDiffEntry: d}
		oldLvl := entryLevel(fromTree, d.Path)
		newLvl := entryLevel(toTree, d.Path)
		oldTxt, hasOld := openPreview(fromBlobs, d.OldBlobHash, oldLvl)
		newTxt, hasNew := openPreview(toBlobs, d.NewBlobHash, newLvl)
		if hasOld || hasNew {
			diffStr, trunc := formatCompactLineDiff(d.Path, oldTxt, newTxt)
			item.DiffText = diffStr
			item.Truncated = trunc
			if len(oldTxt) <= maxDiffPreviewBytes {
				item.OldText = oldTxt
			}
			if len(newTxt) <= maxDiffPreviewBytes {
				item.NewText = newTxt
			}
		}
		out = append(out, item)
	}
	return out, nil
}

func formatCompactLineDiff(path, oldText, newText string) (string, bool) {
	oldLines := splitLinesNonNil(oldText)
	newLines := splitLinesNonNil(newText)
	var sb strings.Builder
	fmt.Fprintf(&sb, "--- a/%s\n+++ b/%s\n", path, path)

	// Trim shared prefix and suffix lines for a crisp, focused hunk.
	prefix := 0
	for prefix < len(oldLines) && prefix < len(newLines) && oldLines[prefix] == newLines[prefix] {
		prefix++
	}
	oldEnd := len(oldLines)
	newEnd := len(newLines)
	for oldEnd > prefix && newEnd > prefix && oldLines[oldEnd-1] == newLines[newEnd-1] {
		oldEnd--
		newEnd--
	}
	for i := max(0, prefix-1); i < prefix; i++ {
		sb.WriteString(" " + oldLines[i] + "\n")
	}
	for i := prefix; i < oldEnd; i++ {
		sb.WriteString("-" + oldLines[i] + "\n")
	}
	for i := prefix; i < newEnd; i++ {
		sb.WriteString("+" + newLines[i] + "\n")
	}
	for i := oldEnd; i < min(len(oldLines), oldEnd+1); i++ {
		sb.WriteString(" " + oldLines[i] + "\n")
	}
	res := sb.String()
	if len(res) > maxDiffPreviewBytes {
		return res[:maxDiffPreviewBytes] + "\n... (truncated)", true
	}
	return res, false
}

func splitLinesNonNil(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

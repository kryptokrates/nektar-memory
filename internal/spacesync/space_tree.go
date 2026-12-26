package spacesync

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

const (
	defaultSpaceTreeEdits = 120
	maxSpaceTreeEdits     = 500
	editMergeWindowSec    = 5
)

// SpaceTreeFile is one user-visible file in a Space. Derived section index entries
// (e.g. "notes/a.md#intro") are folded into their parent file.
type SpaceTreeFile struct {
	Path        string `json:"path"`
	Level       int    `json:"level"`
	Size        int64  `json:"size"`
	MediaType   string `json:"mediaType,omitempty"`
	Sections    int    `json:"sections,omitempty"`
	Edits       int    `json:"edits"`
	UpdatedAt   int64  `json:"updatedAt,omitempty"`
	LastAuthor  string `json:"lastAuthor,omitempty"`
	LastMessage string `json:"lastMessage,omitempty"`
	// LockedSeq is the latest Vault Access Level fragment for a whole-file secret (kept out of the Git tree);
	// reveal it via POST /v1/vault/items/read. LockedParts counts sealed inline blocks inside the file.
	LockedSeq   int64 `json:"lockedSeq,omitempty"`
	LockedParts int   `json:"lockedParts,omitempty"`
	LatestSeq   int64 `json:"latestSeq,omitempty"`
	Paused      bool  `json:"paused,omitempty"`
}

// SpaceTreeEdit is one human-level change (consecutive machine commits for the same file are merged).
type SpaceTreeEdit struct {
	CommitHash string   `json:"commitHash"`
	FromCommit string   `json:"fromCommit,omitempty"`
	Seq        int64    `json:"seq"`
	Timestamp  int64    `json:"timestamp"`
	Author     string   `json:"author"`
	Message    string   `json:"message"`
	Action     string   `json:"action"` // added | edited | removed | verified
	Paths      []string `json:"paths"`
	Commits    int      `json:"commits"`
}

// SpaceTreeView is a GitHub-style snapshot of a Space: current files plus recent edit history.
type SpaceTreeView struct {
	Space        string          `json:"space"`
	Branch       string          `json:"branch"`
	HeadCommit   string          `json:"headCommit,omitempty"`
	Files        []SpaceTreeFile `json:"files"`
	Edits        []SpaceTreeEdit `json:"edits"`
	TotalCommits int             `json:"totalCommits"`
	Truncated    bool            `json:"truncated,omitempty"`
}

func baseFilePath(p string) string {
	if i := strings.IndexByte(p, '#'); i > 0 {
		return p[:i]
	}
	return p
}

// SpaceTreeDeps are the read-only stores BuildSpaceTree needs.
type SpaceTreeDeps struct {
	Engine *memengine.Service
	DB     *store.DB
	Index  *memindex.Index
}

type treeBuilder struct {
	eng *memengine.Service
	db  *store.DB
	idx *memindex.Index
}

// BuildSpaceTree returns the current file tree of space (main branch by default) and its recent edits
// with the writing client resolved from the local access log.
func BuildSpaceTree(ctx context.Context, deps SpaceTreeDeps, space, branch string, maxEdits int) (*SpaceTreeView, error) {
	if deps.Engine == nil {
		return nil, errors.New("spacesync: engine unavailable")
	}
	return (&treeBuilder{eng: deps.Engine, db: deps.DB, idx: deps.Index}).build(ctx, space, branch, maxEdits)
}

func (b *treeBuilder) build(ctx context.Context, space, branch string, maxEdits int) (*SpaceTreeView, error) {
	sp := strings.TrimSpace(space)
	if sp == "" {
		return nil, errors.New("spacesync: space is required")
	}
	br := strings.TrimSpace(branch)
	if br == "" {
		br = memrepo.DefaultBranch
	}
	if maxEdits <= 0 || maxEdits > maxSpaceTreeEdits {
		maxEdits = defaultSpaceTreeEdits
	}
	c, tr, _, err := b.eng.RepoTree(ctx, sp, br, "")
	if err != nil {
		return nil, err
	}
	view := &SpaceTreeView{Space: sp, Branch: br, Files: []SpaceTreeFile{}, Edits: []SpaceTreeEdit{}}
	if c != nil {
		view.HeadCommit = c.CommitHash
	}
	byPath := foldTreeFiles(tr)
	b.mergeLockedVaultFiles(ctx, sp, byPath)

	commits, err := b.eng.RepoLog(ctx, sp, br, maxEdits+1)
	if err != nil {
		return nil, err
	}
	if len(commits) > maxEdits {
		commits = commits[:maxEdits]
		view.Truncated = true
	}
	if b.db != nil {
		view.TotalCommits, _ = b.db.CountMemCommits(sp)
	}
	var writers map[int64]string
	if b.idx != nil {
		writers = b.idx.NoteWriters(ctx, sp)
	}
	view.Edits = b.buildSpaceEdits(ctx, sp, commits, writers)

	for _, e := range view.Edits {
		for _, p := range e.Paths {
			f := byPath[p]
			if f == nil {
				continue
			}
			f.Edits++
			if f.UpdatedAt == 0 {
				f.UpdatedAt = e.Timestamp
				f.LastAuthor = e.Author
				f.LastMessage = e.Message
			}
			if f.LatestSeq == 0 && e.Seq > 0 {
				f.LatestSeq = e.Seq
			}
		}
	}
	b.populateLatestSeqAndPaused(ctx, sp, byPath)
	for _, f := range byPath {
		view.Files = append(view.Files, *f)
	}
	sort.Slice(view.Files, func(i, j int) bool { return view.Files[i].Path < view.Files[j].Path })
	return view, nil
}

func foldTreeFiles(tr *memrepo.TreeObject) map[string]*SpaceTreeFile {
	byPath := make(map[string]*SpaceTreeFile)
	if tr == nil {
		return byPath
	}
	for _, e := range tr.Entries {
		base := baseFilePath(e.Path)
		if base == "" {
			continue
		}
		f := byPath[base]
		if f == nil {
			f = &SpaceTreeFile{Path: base}
			byPath[base] = f
		}
		f.Level = max(f.Level, e.Level)
		if e.Path == base {
			f.Size = e.Size
			f.MediaType = e.MediaType
		} else {
			f.Sections++
			if f.MediaType == "" {
				f.MediaType = e.MediaType
			}
		}
	}
	return byPath
}

type lockedRef struct {
	Seq  int64
	Path string
}

// lockedItems lists active Vault Access Level fragments (newest first) without decrypting them.
func (b *treeBuilder) lockedItems(sp string) []lockedRef {
	if b.db == nil {
		return nil
	}
	frags, err := b.db.ListFragments(sp)
	if err != nil {
		return nil
	}
	sup := b.eng.CollectSupersededSeqs(sp)
	var out []lockedRef
	for i := len(frags) - 1; i >= 0; i-- {
		rec := frags[i]
		if rec.Forgotten || rec.Level < memengine.LockedNoteLevel || rec.Class == "retraction" || sup[rec.Seq] > 0 {
			continue
		}
		out = append(out, lockedRef{Seq: rec.Seq, Path: rec.Path})
	}
	return out
}

// mergeLockedVaultFiles adds Vault Access Level secrets, which are sealed outside the Git tree, as files.
func (b *treeBuilder) mergeLockedVaultFiles(_ context.Context, sp string, byPath map[string]*SpaceTreeFile) {
	for _, it := range b.lockedItems(sp) {
		base := baseFilePath(it.Path)
		if base == "" {
			base = fmt.Sprintf("locked#%d", it.Seq)
		}
		f := byPath[base]
		switch {
		case f == nil:
			byPath[base] = &SpaceTreeFile{Path: base, Level: memengine.LockedNoteLevel, LockedSeq: it.Seq, MediaType: "text/markdown"}
		case f.LockedSeq > 0:
			// already mapped to the newest sealed revision of this whole-file secret
		case f.Size > 0 || f.Sections > 0:
			f.LockedParts++
		default:
			f.LockedSeq = it.Seq
			f.Level = max(f.Level, memengine.LockedNoteLevel)
		}
	}
}

func (b *treeBuilder) buildSpaceEdits(ctx context.Context, sp string, commits []memrepo.CommitObject, writers map[int64]string) []SpaceTreeEdit {
	out := make([]SpaceTreeEdit, 0, len(commits))
	for _, cm := range commits {
		paths, action := b.commitChangedFiles(ctx, sp, cm)
		author := strings.TrimSpace(writers[cm.Seq])
		if author == "" && cm.GitMeta != nil {
			author = strings.TrimSpace(cm.GitMeta.AuthorName)
		}
		if isVerifiedCaptureMessage(cm.Message) {
			action = "verified"
		}
		from := ""
		if len(cm.Parents) > 0 {
			from = cm.Parents[0].CommitHash
		}
		cur := SpaceTreeEdit{
			CommitHash: cm.CommitHash,
			FromCommit: from,
			Seq:        cm.Seq,
			Timestamp:  cm.Timestamp,
			Author:     author,
			Message:    humanEditMessage(cm.Message, action, paths),
			Action:     action,
			Paths:      paths,
			Commits:    1,
		}
		if n := len(out); n > 0 && canMergeEdits(out[n-1], cur) {
			prev := &out[n-1]
			prev.FromCommit = cur.FromCommit
			prev.Commits++
			prev.Paths = unionPaths(prev.Paths, cur.Paths)
			if prev.Author == "" {
				prev.Author = cur.Author
			}
			if cur.Action == "added" || cur.Action == "verified" {
				prev.Action = cur.Action
				prev.Message = humanEditMessage(cm.Message, cur.Action, prev.Paths)
			}
			continue
		}
		out = append(out, cur)
	}
	for i := range out {
		if out[i].Author == "" {
			out[i].Author = "local"
		}
	}
	return out
}

func (b *treeBuilder) commitChangedFiles(ctx context.Context, sp string, cm memrepo.CommitObject) ([]string, string) {
	diff, err := b.eng.RepoDiff(ctx, sp, "", cm.CommitHash)
	if err != nil || len(diff) == 0 {
		return b.fragmentChangedFile(sp, cm.Seq)
	}
	var paths []string
	seen := make(map[string]bool)
	statusByBase := make(map[string]string)
	for _, d := range diff {
		base := baseFilePath(d.Path)
		if base == "" {
			continue
		}
		if !seen[base] {
			seen[base] = true
			paths = append(paths, base)
		}
		if d.Path == base || statusByBase[base] == "" {
			statusByBase[base] = d.Status
		}
	}
	action := "edited"
	if len(paths) > 0 {
		allAdded, allDeleted := true, true
		for _, p := range paths {
			switch statusByBase[p] {
			case "added":
				allDeleted = false
			case "deleted":
				allAdded = false
			default:
				allAdded, allDeleted = false, false
			}
		}
		switch {
		case allAdded:
			action = "added"
		case allDeleted:
			action = "removed"
		}
	}
	return paths, action
}

// fragmentChangedFile resolves the file of a commit that left the Git tree unchanged (e.g. a Vault Access Level seal).
func (b *treeBuilder) fragmentChangedFile(sp string, seq int64) ([]string, string) {
	if b.db == nil || seq <= 0 {
		return nil, "edited"
	}
	rec, err := b.db.GetFragment(sp, seq)
	if err != nil || strings.TrimSpace(rec.Path) == "" {
		return nil, "edited"
	}
	action := "edited"
	if rec.Level >= memengine.LockedNoteLevel {
		action = "sealed"
	}
	return []string{baseFilePath(rec.Path)}, action
}

func canMergeEdits(newer, older SpaceTreeEdit) bool {
	if newer.Timestamp-older.Timestamp > editMergeWindowSec || older.Timestamp-newer.Timestamp > editMergeWindowSec {
		return false
	}
	if newer.Author != "" && older.Author != "" && newer.Author != older.Author {
		return false
	}
	if len(newer.Paths) == 0 || len(older.Paths) == 0 {
		return false
	}
	set := make(map[string]bool, len(newer.Paths))
	for _, p := range newer.Paths {
		set[p] = true
	}
	for _, p := range older.Paths {
		if set[p] {
			return true
		}
	}
	return false
}

func unionPaths(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, p := range append(append([]string{}, a...), b...) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

var trailingIDPattern = regexp.MustCompile(`\s+[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\s*$`)

func isVerifiedCaptureMessage(msg string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(msg)), "auto-capture verified agent work")
}

// humanEditMessage turns internal commit messages into short plain-English history lines.
func humanEditMessage(raw, action string, paths []string) string {
	msg := strings.TrimSpace(trailingIDPattern.ReplaceAllString(strings.TrimSpace(raw), ""))
	low := strings.ToLower(msg)
	switch {
	case isVerifiedCaptureMessage(msg):
		return "Saved verified agent work"
	case strings.HasPrefix(low, "handoff:"):
		return "Updated handoff"
	case strings.HasPrefix(low, "directive("):
		return "Auto-saved note"
	case msg == "" || strings.HasPrefix(low, "mdsync:") || strings.HasPrefix(low, "lattice:") ||
		strings.HasPrefix(low, "ingest:") || strings.HasPrefix(low, "remember"):
		verb := map[string]string{"added": "Added", "removed": "Removed", "verified": "Saved", "sealed": "Sealed"}[action]
		if verb == "" {
			verb = "Edited"
		}
		if len(paths) == 0 {
			return verb + " note"
		}
		if len(paths) == 1 {
			return verb + " " + paths[0]
		}
		return fmt.Sprintf("%s %s (+%d)", verb, paths[0], len(paths)-1)
	default:
		return msg
	}
}

func (b *treeBuilder) populateLatestSeqAndPaused(ctx context.Context, sp string, byPath map[string]*SpaceTreeFile) {
	b.populateLatestSeqs(sp, byPath)
	if b.idx == nil {
		return
	}
	paused := b.idx.ListPausedSeqs(ctx, sp)
	for _, f := range byPath {
		seq := f.LatestSeq
		if seq == 0 {
			seq = f.LockedSeq
		}
		if seq > 0 && paused[seq] {
			f.Paused = true
		}
	}
}

func (b *treeBuilder) populateLatestSeqs(sp string, byPath map[string]*SpaceTreeFile) {
	if b.db == nil {
		return
	}
	frags, err := b.db.ListFragments(sp)
	if err != nil {
		return
	}
	sup := b.eng.CollectSupersededSeqs(sp)
	for i := len(frags) - 1; i >= 0; i-- {
		rec := frags[i]
		if rec.Forgotten || rec.Class == "retraction" || sup[rec.Seq] > 0 {
			continue
		}
		if f := byPath[baseFilePath(rec.Path)]; f != nil && f.LatestSeq == 0 {
			f.LatestSeq = rec.Seq
		}
	}
}

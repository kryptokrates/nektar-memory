package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memengine"

	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/extract"
	"github.com/kryptokrates/nektar-memory/internal/ilang"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

// enrichRecalledWithGraphAndSessions optionally expands recalled fragments with 1-hop wikilink/backlink
// neighbors (MatchMode="graph_1hop") and passive coding-session capsules (MatchMode="session_capsule").
func (a *App) enrichRecalledWithGraphAndSessions(
	ctx context.Context,
	opts RecallOptions,
	principal guard.Principal,
	allowedSpaces map[string]bool,
	base []memengine.RecalledFragment,
) []memengine.RecalledFragment {
	if a == nil || a.Index == nil || strings.TrimSpace(opts.AtCommit) != "" {
		return base
	}
	if !opts.IncludeGraph && !opts.IncludeSessions {
		return base
	}

	out := make([]memengine.RecalledFragment, 0, len(base)+8)
	out = append(out, base...)

	seen := make(map[string]bool, len(base))
	seedsByShard := make(map[string][]int64)
	for _, r := range base {
		if r.Seq > 0 {
			seen[fmt.Sprintf("%s#%d", r.Shard, r.Seq)] = true
			seedsByShard[r.Shard] = append(seedsByShard[r.Shard], r.Seq)
		}
	}

	branchName := strings.TrimSpace(opts.Branch)
	if branchName == "" {
		branchName = "main"
	}

	// 1. 1-hop Wikilink / Backlink neighborhood expansion.
	if opts.IncludeGraph && len(seedsByShard) > 0 {
		for shard, seeds := range seedsByShard {
			if len(allowedSpaces) > 0 && !allowedSpaces[shard] {
				continue
			}
			nSeqs, err := a.Index.Neighbors1Hop(ctx, shard, seeds, 6)
			if err != nil || len(nSeqs) == 0 {
				continue
			}
			blobs, pathSHA, anc, hasTree, _ := a.Engine.ActiveBranchFilter(ctx, shard, branchName)
			for _, nSeq := range nSeqs {
				key := fmt.Sprintf("%s#%d", shard, nSeq)
				if seen[key] {
					continue
				}
				if !opts.OwnerView && a.Index.IsNotePaused(ctx, shard, nSeq) {
					continue
				}
				rec, gErr := a.DB.GetFragment(shard, nSeq)
				if gErr != nil || rec.Seq == 0 || rec.Forgotten || rec.Class == "retraction" {
					continue
				}
				if !opts.IncludeLocked && !opts.OwnerView && rec.Level >= memengine.LockedNoteLevel {
					continue
				}
				if hasTree {
					inTree := (rec.BlobHash != "" && blobs[rec.BlobHash]) ||
						(rec.Path != "" && rec.ContentSHA256 != "" && pathSHA[rec.Path+"\x00"+strings.ToLower(rec.ContentSHA256)])
					if !inTree {
						continue
					}
				}
				if supSeq, sErr := a.DB.SupersededBy(rec.Shard, rec.Seq); sErr == nil && supSeq > 0 {
					if !hasTree || len(anc) == 0 || anc[supSeq] {
						continue
					}
				}
				plain, opened := a.Engine.OpenFragmentPlaintext(ctx, rec, memengine.OpenPlaintextOpts{
					Principal: principal,
				})
				if !opened {
					continue
				}
				seen[key] = true
				out = append(out, memengine.RecalledFragment{
					Shard:        rec.Shard,
					Seq:          rec.Seq,
					Path:         rec.Path,
					CommitHash:   rec.CommitHash,
					Text:         string(plain),
					HDP:          rec.HDP,
					Leaf:         rec.Leaf,
					Level:        rec.Level,
					Class:        rec.Class,
					Public:       rec.Public,
					LatticeEpoch: rec.LatticeEpoch,
					AnchorTxID:   rec.AnchorTxID,
					MatchMode:    "graph_1hop",
					CreatedAt:    rec.CreatedAt,
				})
			}
		}
	}

	// 2. Passive Coding-Session Capsule expansion.
	if opts.IncludeSessions {
		caps, err := a.Index.SearchSessions(ctx, opts.Query, strings.TrimSpace(opts.Space), 5)
		if err == nil {
			states, _ := a.Index.ListSpaceStates(ctx)
			for _, c := range caps {
				st := states[c.Space]
				if !opts.OwnerView && (st == memindex.SpacePaused || st == memindex.SpaceArchived) {
					continue
				}
				out = append(out, memengine.RecalledFragment{
					Shard:     c.Space,
					Seq:       0,
					Path:      "sessions/" + c.SessionID + ".md",
					Text:      c.FormatMarkdown(),
					Level:     memengine.DefaultPrivateNoteLevel,
					Class:     "session",
					MatchMode: "session_capsule",
					CreatedAt: c.UpdatedUnix,
				})
			}
		}
	}
	return out
}

// CaptureSession scrubs and persists a passive coding-session capsule in local SQLite FTS5.
func (a *App) CaptureSession(ctx context.Context, cap memindex.SessionCapsule) error {
	if a == nil || a.Index == nil {
		return nil
	}
	// Run deterministic secret scrubbing on all free-text fields before writing to SQLite.
	draft := extract.SynthesizeSessionCapsule(extract.SessionTranscriptInput{
		SessionID: cap.SessionID,
		Client:    cap.Client,
		Space:     cap.Space,
		CWD:       cap.CWD,
		Branch:    cap.Branch,
		Messages: []extract.SessionMessage{
			{Role: "user", Text: cap.PromptGoal},
			{Role: "assistant", Text: cap.OutcomeSummary},
		},
	})
	if draft.PromptGoal != "" {
		cap.PromptGoal = draft.PromptGoal
	}
	if draft.OutcomeSummary != "" {
		cap.OutcomeSummary = draft.OutcomeSummary
	}
	cleanCmds := make([]string, 0, len(cap.CommandsRun))
	for _, cmd := range cap.CommandsRun {
		cd := extract.SynthesizeSessionCapsule(extract.SessionTranscriptInput{
			Tools: []extract.SessionToolActivity{{Command: cmd}},
		})
		if len(cd.CommandsRun) > 0 {
			cleanCmds = append(cleanCmds, cd.CommandsRun[0])
		}
	}
	cap.CommandsRun = cleanCmds
	return a.Index.UpsertSessionCapsule(ctx, cap)
}

// PromoteSessionResult reports the durable Space note created from a promoted session capsule.
type PromoteSessionResult struct {
	OK        bool                    `json:"ok"`
	SessionID string                  `json:"sessionId"`
	Space     string                  `json:"space"`
	Path      string                  `json:"path"`
	Seq       int64                   `json:"seq"`
	Commit    string                  `json:"commitHash,omitempty"`
	Capsule   *memindex.SessionCapsule `json:"capsule,omitempty"`
}

// PromoteSessionToNote promotes a local passive coding-session capsule into a Git-versioned Space Markdown note.
func (a *App) PromoteSessionToNote(ctx context.Context, clientID, sessionID, targetSpace, relPath string) (*PromoteSessionResult, error) {
	if a == nil || a.Index == nil {
		return nil, memindex.ErrSessionNotFound
	}
	cap, err := a.Index.GetSessionCapsule(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	sp := strings.TrimSpace(targetSpace)
	if sp == "" {
		sp = strings.TrimSpace(cap.Space)
	}
	if sp == "" {
		sp = memengine.PersonalSpace
	}
	p := strings.TrimSpace(filepath.ToSlash(relPath))
	if p == "" {
		dateStr := time.Unix(cap.UpdatedUnix, 0).UTC().Format("2006-01-02")
		shortID := cap.SessionID
		if len(shortID) > 16 {
			shortID = shortID[:16]
		}
		shortID = strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				return r
			}
			return '-'
		}, shortID)
		p = fmt.Sprintf("memory/sessions/%s-%s.md", dateStr, strings.Trim(shortID, "-"))
	}
	rem, err := a.Remember(ctx, clientID, memengine.RememberInput{
		Shard:         sp,
		Branch:        "main",
		Path:          p,
		Text:          cap.FormatMarkdown(),
		Class:         "session",
		Level:         memengine.DefaultPrivateNoteLevel,
		CommitMessage: "Promote coding session " + cap.SessionID,
		SessionID:     cap.SessionID,
	})
	if err != nil {
		return nil, err
	}
	_ = a.Index.MarkSessionPromoted(ctx, cap.SessionID, rem.Seq)
	cap.PromotedSeq = rem.Seq
	return &PromoteSessionResult{
		OK:        true,
		SessionID: cap.SessionID,
		Space:     rem.Shard,
		Path:      p,
		Seq:       rem.Seq,
		Commit:    rem.CommitHash,
		Capsule:   cap,
	}, nil
}

func firstHeadingOrStem(relPath, body string) string {
	for _, line := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "# ") {
			return strings.TrimSpace(t[2:])
		}
	}
	if strings.TrimSpace(relPath) != "" {
		return strings.TrimSuffix(filepath.Base(relPath), filepath.Ext(relPath))
	}
	return "Untitled Note"
}

// SpaceGraph builds the active Obsidian / Basic-Memory compatible Markdown link graph for space.
func (a *App) SpaceGraph(ctx context.Context, space, branch string) (*memindex.SpaceGraphReport, error) {
	sp := strings.TrimSpace(space)
	if sp == "" {
		sp = memengine.PersonalSpace
	}
	br := strings.TrimSpace(branch)
	if br == "" {
		br = "main"
	}
	recalled, err := a.Engine.Recall(ctx, memengine.RecallInput{
		Shard:                sp,
		Branch:               br,
		Limit:                500,
		AllowUnanchoredDraft: true,
		Principal:            memengine.OwnerPrincipal(),
	})
	if err != nil {
		return nil, err
	}
	var nodes []memindex.GraphNodeInput
	for _, item := range recalled {
		if item.Level >= memengine.LockedNoteLevel {
			continue // Locked L80 notes never participate in graph visualization
		}
		// Ensure graph metadata is populated even for notes imported prior to the graph migration.
		_ = a.Index.IndexFragment(ctx, item.Shard, item.Seq, item.Level, item.Path, item.Text)
		nodes = append(nodes, memindex.GraphNodeInput{
			Seq:   item.Seq,
			Path:  item.Path,
			Title: firstHeadingOrStem(item.Path, item.Text),
		})
	}
	return a.Index.BuildSpaceGraph(ctx, sp, nodes)
}

// NoteConnections returns outgoing links, incoming backlinks, and tags for one Space note.
func (a *App) NoteConnections(ctx context.Context, space string, seq int64, relPath string) (*memindex.NoteGraphConnections, error) {
	sp := strings.TrimSpace(space)
	if sp == "" {
		sp = memengine.PersonalSpace
	}
	return a.Index.NoteLinksAndBacklinks(ctx, sp, seq, relPath)
}

// ConsolidateSpace runs zero-LLM duplicate, fact-conflict, broken-wikilink, and TTL hygiene analysis on a Space.
func (a *App) ConsolidateSpace(ctx context.Context, space, branch string, threshold float64) (*ilang.ConsolidateReport, error) {
	sp := strings.TrimSpace(space)
	if sp == "" {
		sp = memengine.PersonalSpace
	}
	br := strings.TrimSpace(branch)
	if br == "" {
		br = "main"
	}
	recalled, err := a.Engine.Recall(ctx, memengine.RecallInput{
		Shard:                sp,
		Branch:               br,
		Limit:                500,
		AllowUnanchoredDraft: true,
		Principal:            memengine.OwnerPrincipal(),
	})
	if err != nil {
		return nil, err
	}
	files, _ := reconstructSpaceFiles(recalled)
	// Also include unpathed individual notes under synthetic paths so note-only Spaces are audited too.
	for _, item := range recalled {
		if item.Level >= memengine.LockedNoteLevel {
			continue
		}
		if strings.TrimSpace(item.Path) == "" {
			files[fmt.Sprintf("notes/note-%d.md", item.Seq)] = item.Text
		}
	}
	knownDoors := a.knownDoorMap(sp)
	ownerPub := ""
	if a.Port != nil {
		ownerPub = a.Port.IdentityPubHex()
	}
	return ilang.ConsolidateBrain(ilang.ConsolidateOpts{
		Space:               sp,
		OwnerPubHex:         ownerPub,
		Files:               files,
		KnownDoors:          knownDoors,
		SimilarityThreshold: threshold,
	}), nil
}

// ConsolidateDir runs zero-LLM duplicate, fact-conflict, broken-wikilink, and TTL hygiene analysis on a local folder.
func (a *App) ConsolidateDir(rootDir, space string, threshold float64) (*ilang.ConsolidateReport, error) {
	absRoot, err := filepath.Abs(strings.TrimSpace(rootDir))
	if err != nil {
		return nil, err
	}
	files := make(map[string]string)
	err = filepath.WalkDir(absRoot, func(p string, d os.DirEntry, wErr error) error {
		if wErr != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" || name == ".nektar-local" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(strings.ToLower(d.Name()), ".md") {
			return nil
		}
		if raw, rErr := os.ReadFile(p); rErr == nil {
			if rel, relErr := filepath.Rel(absRoot, p); relErr == nil {
				files[filepath.ToSlash(rel)] = string(raw)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sp := strings.TrimSpace(space)
	knownDoors := a.knownDoorMap(sp)
	ownerPub := ""
	if a != nil && a.Port != nil {
		ownerPub = a.Port.IdentityPubHex()
	}
	return ilang.ConsolidateBrain(ilang.ConsolidateOpts{
		Space:               sp,
		OwnerPubHex:         ownerPub,
		Files:               files,
		KnownDoors:          knownDoors,
		SimilarityThreshold: threshold,
	}), nil
}

func (a *App) knownDoorMap(space string) map[string]bool {
	if a == nil || a.DB == nil || a.Port == nil || strings.TrimSpace(space) == "" {
		return nil
	}
	dm := doors.NewManager(a.DB, a.Port, bstack.NewGroupRegistry())
	st := dm.Status(strings.TrimSpace(space))
	if st == nil || len(st.Doors) == 0 {
		return nil
	}
	out := make(map[string]bool, len(st.Doors))
	for k := range st.Doors {
		out[k] = true
	}
	return out
}

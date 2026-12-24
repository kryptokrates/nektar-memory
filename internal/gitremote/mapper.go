package gitremote

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/materialize"
	"github.com/kryptokrates/nektar-memory/internal/mdsync"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

// IngestCommitReport summarizes how one Git push commit was mapped onto Nektar + LightBSV primitives.
type IngestCommitReport struct {
	Space            string   `json:"space"`
	Branch           string   `json:"branch"`
	FilesCommitted   int      `json:"filesCommitted"`
	LockedSiphoned   int      `json:"lockedSiphoned"`
	LogsStreamed     int      `json:"logsStreamed"`
	HandoffReceipt   string   `json:"handoffReceipt,omitempty"`
	HubSynced        bool     `json:"hubSynced,omitempty"`
	ChirpRootHex     string   `json:"chirpRootHex,omitempty"`
	SyncedFactsCount int      `json:"syncedFactsCount,omitempty"`
	Warnings         []string `json:"warnings,omitempty"`
}

// IngestPushedTree enforces RFC-007 fail-closed secret safety and maps Mem-Forever / Imprint paths
// onto nektar-core/memrepo, L80 CLKA vaults, RFC 6962 blogs streams, handoff TransitionRecords,
// and optional Judge Automaton + LightBSV Hub replication.
func IngestPushedTree(
	ctx context.Context,
	app *service.App,
	target *RemoteTarget,
	branch, commitMsg string,
	files map[string][]byte,
	deleted []string,
) (*IngestCommitReport, error) {
	if strings.TrimSpace(branch) == "" {
		branch = "main"
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	// Step A: Fail-closed secret gate BEFORE committing a single byte!
	for _, p := range paths {
		if err := doors.CheckPushSecretSafety(p, files[p]); err != nil {
			return nil, err
		}
	}

	rep := &IngestCommitReport{
		Space:  target.Space,
		Branch: branch,
	}
	msg := strings.TrimSpace(commitMsg)
	if msg == "" {
		msg = "git-remote-nektar: push " + branch
	}

	// Step B: Canonical RFC-007 §2.3 path-to-primitive routing!
	for _, rawPath := range paths {
		cleanPath := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(rawPath)), "./")
		data := files[rawPath]
		lowerPath := strings.ToLower(cleanPath)
		if strings.HasSuffix(lowerPath, "/.gitkeep") || lowerPath == ".gitkeep" ||
			strings.HasSuffix(lowerPath, "/.keep") || lowerPath == ".keep" ||
			len(bytes.TrimSpace(data)) == 0 {
			continue
		}

		// 1. log/** -> append-only RFC 6962 `blogs` stream (`blb\x01`/`bla\x01`) + Locked L80 fragment!
		if strings.HasPrefix(lowerPath, "log/") {
			if _, err := doors.AppendOwnerLogStream(app.DB, app.Port, target.Space, cleanPath, data); err != nil {
				return nil, fmt.Errorf("gitremote: append blogs stream for %s: %w", cleanPath, err)
			}
			if _, err := app.Remember(ctx, "git-remote-nektar", memengine.RememberInput{
				Shard:         target.Space,
				Branch:        branch,
				Path:          cleanPath,
				Text:          string(data),
				CommitMessage: msg + " [blogs L80]",
				Level:         memengine.LockedNoteLevel,
			}); err != nil {
				return nil, err
			}
			rep.LogsStreamed++
			rep.FilesCommitted++
			continue
		}

		// 2. handoff/CURRENT.md -> HandoffReview + hash-chained TransitionRecord + nektarr1.* receipt.
		if strings.EqualFold(cleanPath, mdsync.BrainHandoffPath) {
			hc, err := app.ReviewAndCommitHandoff(ctx, "git-remote-nektar", target.Space, branch, string(data), true, false)
			if err != nil {
				return nil, err
			}
			if hc.Committed {
				rep.HandoffReceipt = hc.ReceiptToken
				rep.FilesCommitted++
			} else {
				// Only fall back to plain Remember if the file simply had no ::PROGRESS block at all (non-Mem-Forever repo)
				// AND there was no existing ::PROGRESS in HEAD; any actual provenance/boundary/replay rejection MUST fail closed!
				if hc.Review != nil && hc.Review.Status == "rejected" {
					onlyMissingProgress := hc.Review.PreviousProgress == nil &&
						len(hc.Review.Reasons) == 1 &&
						strings.Contains(hc.Review.Reasons[0], "missing a ::PROGRESS")
					if !onlyMissingProgress {
						return nil, fmt.Errorf("gitremote: handoff/CURRENT.md rejected fail-closed: %s", strings.Join(hc.Review.Reasons, "; "))
					}
				}
				if _, rErr := app.Remember(ctx, "git-remote-nektar", memengine.RememberInput{
					Shard:         target.Space,
					Branch:        branch,
					Path:          cleanPath,
					Text:          string(data),
					CommitMessage: msg,
					Level:         memengine.DefaultPrivateNoteLevel,
				}); rErr != nil {
					return nil, rErr
				}
				rep.FilesCommitted++
			}
			continue
		}

		// 3. Markdown files (memory/*.md, BRAIN.md, soul/**, *.dna.md, etc.) -> auto-siphon inline lock blocks to Locked Vault!
		storeText := string(data)
		if isMarkdownPath(lowerPath) {
			sh := materialize.ShatterDocument(cleanPath, "text/markdown", string(data))
			if len(sh.Locks) > 0 {
				lockRefs := make(map[int]string, len(sh.Locks))
				for _, lk := range sh.Locks {
					lockPath := fmt.Sprintf("%s#__lock_%d", sh.RelPath, lk.Index)
					lRes, lErr := app.Remember(ctx, "git-remote-nektar", memengine.RememberInput{
						Shard:         target.Space,
						Branch:        branch,
						Path:          lockPath,
						Text:          lk.SecretText,
						CommitMessage: msg + " [Locked Vault lock]",
						Level:         memengine.LockedNoteLevel,
					})
					if lErr != nil {
						return nil, lErr
					}
					stored, gErr := app.DB.GetFragment(target.Space, lRes.Seq)
					if gErr != nil || len(stored.Ciphertext) == 0 {
						return nil, fmt.Errorf("gitremote: locked fragment %s#%d missing ciphertext", target.Space, lRes.Seq)
					}
					ehHex := core.ToHex(core.ComputeEH(stored.Ciphertext))
					eh16 := ehHex
					if len(eh16) > 16 {
						eh16 = eh16[:16]
					}
					lockRefs[lk.Index] = mdsync.FormatLockedStub(target.Space, lRes.Seq, eh16)
					rep.LockedSiphoned++
				}
				var buf bytes.Buffer
				for _, sl := range sh.Slots {
					buf.WriteString(materialize.BindLockTokens(sl.BodyTemplate, func(idx int) string {
						return lockRefs[idx]
					}))
					buf.WriteString(sl.SeparatorAfter)
				}
				storeText = buf.String()
			}

			// Optional Glass Wall fact bridge if Judge is configured and file has structured ```nektar-facts!
			if app.Judge != nil && app.Judge.Configured() {
				ex := judgebridge.ExtractFrontmatterFacts([]byte(storeText))
				if ex.Shard != "" && len(ex.Atoms) > 0 {
					if _, sErr := app.Judge.SyncFacts(ctx, judgebridge.SyncFactsRequest{
						Shard:      ex.Shard,
						Domain:     ex.Domain,
						Tier:       ex.Tier,
						Path:       cleanPath,
						Atoms:      ex.Atoms,
						Annotation: "git-remote-nektar:" + target.Space + "/" + cleanPath,
					}); sErr == nil {
						rep.SyncedFactsCount += len(ex.Atoms)
					}
				}
			}
		}

		// Explicit remote Hub URL (`nektar+http(s)://...`) publishes non-log files as Public (Zone 0)
		// after [!LOCK] siphon + CheckPushSecretSafety; local-only `nektar://local/<space>` stays Working Memory (25).
		noteLevel := memengine.DefaultPrivateNoteLevel
		notePublic := false
		if strings.TrimSpace(target.HubURL) != "" {
			noteLevel = 0
			notePublic = true
		}
		if _, err := app.Remember(ctx, "git-remote-nektar", memengine.RememberInput{
			Shard:         target.Space,
			Branch:        branch,
			Path:          cleanPath,
			Text:          storeText,
			CommitMessage: msg,
			Level:         noteLevel,
			Public:        notePublic,
		}); err != nil {
			return nil, err
		}
		rep.FilesCommitted++
	}

	// Track deleted paths cleanly via append-only retraction fragments in __access__ (for git clone projection).
	if len(deleted) > 0 || len(paths) > 0 {
		curDel, dErr := loadGitRemoteDeletedPaths(app.DB, target.Space, branch)
		if dErr != nil {
			return nil, fmt.Errorf("gitremote: load deleted paths: %w", dErr)
		}
		for _, dp := range deleted {
			clean := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(dp)), "./")
			if clean != "" && !curDel[clean] {
				if err := appendGitRemoteTombstone(ctx, app, target.Space, branch, clean, true); err != nil {
					return nil, fmt.Errorf("gitremote: record deletion tombstone %s: %w", clean, err)
				}
				curDel[clean] = true
			}
		}
		for _, rawPath := range paths {
			clean := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(rawPath)), "./")
			if clean != "" && curDel[clean] {
				if err := appendGitRemoteTombstone(ctx, app, target.Space, branch, clean, false); err != nil {
					return nil, fmt.Errorf("gitremote: clear deletion tombstone %s: %w", clean, err)
				}
				delete(curDel, clean)
			}
		}
	}

	// Step C: Optional LightBSV Hub replication ONLY when the caller explicitly targeted a remote Hub URL
	// (`nektar://<hub>/<space>`) — never silently exfiltrate local-only pushes via NEKTAR_HUB_URLS.
	if hubURL := strings.TrimSpace(target.HubURL); hubURL != "" {
		chirpRoot, err := replicateArchiveToHub(ctx, app, target.Space, branch, hubURL)
		if err != nil {
			return nil, fmt.Errorf("gitremote: replicate to explicit Hub %s: %w", hubURL, err)
		}
		rep.HubSynced = true
		rep.ChirpRootHex = chirpRoot
	}

	return rep, nil
}

const (
	gitRemoteTombstoneShard = "__access__"
	gitRemoteTombstoneClass = "gitremote-tombstone"
)

type gitRemoteTombstone struct {
	Space   string `json:"space"`
	Branch  string `json:"branch"`
	Path    string `json:"path"`
	Deleted bool   `json:"deleted"`
}

func appendGitRemoteTombstone(ctx context.Context, app *service.App, space, branch, cleanPath string, deleted bool) error {
	if app == nil || app.DB == nil {
		return nil
	}
	raw, err := json.Marshal(gitRemoteTombstone{Space: space, Branch: branch, Path: cleanPath, Deleted: deleted})
	if err != nil {
		return err
	}
	nowUnix := time.Now().Unix()
	pubHex := ""
	if app.Port != nil {
		pubHex, _ = app.Port.SigningPubKeyHex(ctx)
	}
	prov := core.Provenance{Source: "git-remote-nektar", Time: nowUnix, SignerPub: strings.ToLower(strings.TrimSpace(pubHex))}
	if app.Port != nil {
		sig, sErr := app.Port.SignDigest(ctx, core.ProvenanceDigest(raw, prov))
		if sErr != nil {
			return fmt.Errorf("gitremote: sign tombstone: %w", sErr)
		}
		prov.Signature = sig
	}
	provBytes, pErr := core.SerializeProvenanceChecked(prov)
	if pErr != nil {
		return pErr
	}
	hdp := core.ComputeHDPV2(raw, prov)
	leaf := core.ComputeLeaf(core.Fragment{Data: raw, Provenance: prov, HDP: hdp, RecordClass: core.RecordClassFragment, Level: memengine.DefaultPrivateNoteLevel})
	_, _, err = app.DB.AppendFragment(store.FragmentRecord{
		Shard:       gitRemoteTombstoneShard,
		HDP:         core.ToHex(hdp),
		Leaf:        core.ToHex(leaf),
		Data:        raw,
		Provenance:  provBytes,
		Level:       memengine.DefaultPrivateNoteLevel,
		Class:       gitRemoteTombstoneClass,
		RecordClass: core.RecordClassFragment,
		CreatedAt:   nowUnix,
		BatchN:      -1,
		LeafIndex:   -1,
	})
	return err
}

func loadGitRemoteDeletedPaths(db *store.DB, space, branch string) (map[string]bool, error) {
	out := make(map[string]bool)
	if db == nil {
		return out, nil
	}
	frags, err := db.ListFragments(gitRemoteTombstoneShard)
	if err != nil {
		return nil, err
	}
	for _, f := range frags {
		if f.Forgotten || f.Class != gitRemoteTombstoneClass || len(f.Data) == 0 {
			continue
		}
		if len(f.Provenance) > 0 {
			if hdpBytes, hErr := hex.DecodeString(strings.TrimSpace(f.HDP)); hErr != nil || len(hdpBytes) != 32 || !core.VerifyHDP(f.Data, f.Provenance, hdpBytes) {
				continue
			}
		}
		var t gitRemoteTombstone
		if json.Unmarshal(f.Data, &t) == nil && t.Space == space && t.Branch == branch && t.Path != "" {
			if t.Deleted {
				out[t.Path] = true
			} else {
				delete(out, t.Path)
			}
		}
	}
	return out, nil
}

func isMarkdownPath(lower string) bool {
	return strings.HasSuffix(lower, ".md") || strings.HasSuffix(lower, ".markdown") || strings.HasSuffix(lower, ".mdc")
}

package gitremote

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"

	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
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
	AutomatonTxID    string   `json:"automatonTxid,omitempty"`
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

		// 2. handoff/CURRENT.md -> HandoffReview + hash-chained TransitionRecord + nektarr1.* receipt + opt-in L1 NektarAutomaton!
		if strings.EqualFold(cleanPath, mdsync.BrainHandoffPath) {
			hc, err := app.ReviewAndCommitHandoff(ctx, "git-remote-nektar", target.Space, branch, string(data), true, false)
			if err != nil {
				return nil, err
			}
			if hc.Committed {
				rep.HandoffReceipt = hc.ReceiptToken
				rep.FilesCommitted++
				if autoID := strings.TrimSpace(os.Getenv("NEKTAR_HANDOFF_AUTOMATON_ID")); autoID != "" && app.Judge != nil && app.Judge.Configured() {
					if txid, aErr := app.Judge.StepAutomaton(ctx, autoID, "HANDOFF:"+target.Space, hc.CommitHash); aErr == nil {
						rep.AutomatonTxID = txid
					} else {
						rep.Warnings = append(rep.Warnings, fmt.Sprintf("opt-in NektarAutomaton step skipped: %v", aErr))
					}
				}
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

		// 3. Markdown files (memory/*.md, BRAIN.md, soul/**, *.dna.md, etc.) -> auto-siphon > [!LOCK] blocks to CLKA L80!
		storeText := string(data)
		if isMarkdownPath(lowerPath) {
			plan := mdsync.ParseMarkdownPlan(cleanPath, data)
			if len(plan.OnlyMeBlocks) > 0 {
				var reps []mdsync.StubReplacement
				for _, blk := range plan.OnlyMeBlocks {
					lRes, lErr := app.Remember(ctx, "git-remote-nektar", memengine.RememberInput{
						Shard:         target.Space,
						Branch:        branch,
						Path:          blk.SectionPath,
						Text:          blk.Plaintext,
						CommitMessage: msg + " [CLKA L80 lock]",
						Level:         memengine.LockedNoteLevel,
					})
					if lErr != nil {
						return nil, lErr
					}
					reps = append(reps, mdsync.StubReplacement{
						StartByte:   blk.StartByte,
						EndByte:     blk.EndByte,
						Replacement: mdsync.FormatLockedStub(target.Space, lRes.Seq, lRes.HDP),
					})
					rep.LockedSiphoned++
				}
				storeText = string(mdsync.ApplyStubReplacements(data, reps))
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

		if _, err := app.Remember(ctx, "git-remote-nektar", memengine.RememberInput{
			Shard:         target.Space,
			Branch:        branch,
			Path:          cleanPath,
			Text:          storeText,
			CommitMessage: msg,
			Level:         memengine.DefaultPrivateNoteLevel,
		}); err != nil {
			return nil, err
		}
		rep.FilesCommitted++
	}

	// Track deleted paths cleanly via tombstones in KV (for git clone projection).
	if len(deleted) > 0 {
		for _, dp := range deleted {
			clean := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(dp)), "./")
			if clean != "" {
				_ = app.DB.SetKV(fmt.Sprintf("gitremote_del:%s:%s:%s", target.Space, branch, clean), "1")
			}
		}
	}
	for _, rawPath := range paths {
		clean := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(rawPath)), "./")
		if clean != "" {
			_ = app.DB.SetKV(fmt.Sprintf("gitremote_del:%s:%s:%s", target.Space, branch, clean), "")
		}
	}

	// Step C: Optional LightBSV Hub replication (zero-GitHub sync via encrypted .zip -> bstore)!
	hubURL := strings.TrimSpace(target.HubURL)
	explicitHub := hubURL != ""
	if hubURL == "" {
		if envHubs := strings.TrimSpace(os.Getenv("NEKTAR_HUB_URLS")); envHubs != "" {
			hubURL = strings.TrimSpace(strings.Split(envHubs, ",")[0])
		}
	}
	if hubURL != "" {
		if chirpRoot, err := replicateArchiveToHub(ctx, app, target.Space, branch, hubURL); err != nil {
			if explicitHub {
				return nil, fmt.Errorf("gitremote: replicate to explicit Hub %s: %w", hubURL, err)
			}
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("background Hub sync skipped (%s): %v", hubURL, err))
		} else {
			rep.HubSynced = true
			rep.ChirpRootHex = chirpRoot
		}
	}

	return rep, nil
}

func isMarkdownPath(lower string) bool {
	return strings.HasSuffix(lower, ".md") || strings.HasSuffix(lower, ".markdown") || strings.HasSuffix(lower, ".mdc")
}

// replicateArchiveToHub uploads the shareable Open Memory Archive (.zip) to a LightBSV Hub
// via the canonical BRC-104 + BRC-167 CHIRP upload protocol (`/chirp/v1/uploads`).
func replicateArchiveToHub(ctx context.Context, app *service.App, space, branch, hubURL string) (string, error) {
	zipBytes, _, err := app.ExportSpaceArchive(ctx, space, branch, "owner", false)
	if err != nil {
		return "", err
	}
	objStore := app.Objects
	if objStore == nil {
		objStore = bstack.NewMemoryObjectStore()
	}
	_, rootHash, hashes, err := bstack.StoreChirpWithHashes(objStore, zipBytes)
	if err != nil {
		return "", fmt.Errorf("stage chirp closure: %w", err)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	httpClient := core.SafeHTTPClientForNetwork(app.Network, 20*time.Second)
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	}
	if err := bstack.UploadChirpClosure(reqCtx, app.Port.WalletInterface(), httpClient, hubURL, rootHash, objStore, hashes, 3600); err != nil {
		return "", err
	}
	return hex.EncodeToString(rootHash[:]), nil
}

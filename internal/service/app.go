package service

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/backup"
	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/discovery"
	"github.com/kryptokrates/nektar-core/epistemic"
	"github.com/kryptokrates/nektar-core/eventbus"
	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-memory/internal/extract"
	"github.com/kryptokrates/nektar-memory/internal/importer"
	"github.com/kryptokrates/nektar-memory/internal/ingest"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/materialize"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

// Config configures a standalone nektar-memory application instance.
type Config struct {
	DataDir          string
	Network          string // main | testnet | memory
	VerifyBaseURL    string
	HubURLs          []string
	JudgeURL         string
	JudgeBearerToken string
	RequireJudgeGate bool
	JudgePolicyShard string
	CustodyMode      string // embedded (default) | keyless-broker
	SignerEndpoint   string // peer-authenticated IPC endpoint for nektar-signer (required in keyless-broker mode)
	InMemory         bool
}

// App is the top-level universal Markdown memory service composing nektar-core's
// verifiable engine with SQLite FTS5 indexing, AST Markdown sync, ingestion,
// directive undo grace queues, and the optional Nektar Rules bridge.
type App struct {
	DataDir    string
	Network    string
	DB         *store.DB
	Port       *chain.Port
	Engine     *memengine.Service
	Index      *memindex.Index
	Grace      *extract.GraceQueue
	Judge      *judgebridge.Client
	Backup     *backup.Manager
	Discovery  *discovery.Service
	Bus        *eventbus.Bus
	Objects    bstack.ObjectStore
	stopAnchor func()
}

// Open initializes a complete standalone nektar-memory App backed by nektar-core.
func Open(ctx context.Context, cfg Config) (*App, error) {
	netName := strings.TrimSpace(cfg.Network)
	if netName == "" {
		netName = "main"
	}
	dataDir := strings.TrimSpace(cfg.DataDir)
	dbPath := ":memory:"
	if !cfg.InMemory {
		if dataDir == "" {
			home, _ := os.UserHomeDir()
			sub := "main"
			if netName == "testnet" {
				sub = "test"
			}
			dataDir = filepath.Join(home, ".nektar-memory", sub)
		}
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			return nil, fmt.Errorf("service: mkdir dataDir: %w", err)
		}
		dbPath = filepath.Join(dataDir, "nektar-memory.sqlite")
	}

	db, err := store.OpenWithMigrations(dbPath, memindex.Migration)
	if err != nil {
		return nil, fmt.Errorf("service: open store: %w", err)
	}
	idx, err := memindex.New(db)
	if err != nil {
		_ = db.Close()
		return nil, err
	}

	if app, ok, kErr := maybeOpenKeylessApp(ctx, cfg, dataDir, netName, db, idx); kErr != nil {
		_ = db.Close()
		return nil, kErr
	} else if ok {
		return app, nil
	}

	chainCfg := chain.Config{
		Network: netName,
		DataDir: dataDir,
	}
	port, err := chain.Open(ctx, chainCfg)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("service: open chain port: %w", err)
	}

	var objStore bstack.ObjectStore
	if cfg.InMemory || dataDir == "" {
		objStore = bstack.NewMemoryObjectStore()
	} else {
		fsObj, oErr := bstack.NewFileObjectStore(filepath.Join(dataDir, "objects"))
		if oErr != nil {
			_ = port.Close()
			_ = db.Close()
			return nil, fmt.Errorf("service: open object store: %w", oErr)
		}
		objStore = fsObj
	}

	bus := eventbus.New()
	grace := extract.NewGraceQueue(extract.AutoCaptureUndoGraceWindow)

	app := &App{
		DataDir: dataDir,
		Network: netName,
		DB:      db,
		Port:    port,
		Index:   idx,
		Grace:   grace,
		Bus:     bus,
		Objects: objStore,
	}

	verifyBase := strings.TrimSpace(cfg.VerifyBaseURL)
	if verifyBase == "" {
		verifyBase = strings.TrimSpace(os.Getenv("NEKTAR_VERIFY_URL"))
	}

	eng, err := memengine.New(db, port, bstack.NewGroupRegistry(), objStore, memengine.Config{
		VerifyBaseURL: verifyBase,
		ModelID:       receipt.ModelIdentity{Kind: "local", Provider: "nektar-memory", Release: "v0.1"},
		EventBus:      bus,
		Hooks: memengine.Hooks{
			TransformRememberInput: func(hctx context.Context, in *memengine.RememberInput, _ []core.RefinementEdge) error {
				return app.checkAndNormalizeBrainWrite(hctx, in)
			},
			AfterRemember: func(hctx context.Context, rec store.FragmentRecord, plaintext []byte) {
				if rec.Class == materialize.DocSpineClass {
					return
				}
				_ = idx.IndexFragment(hctx, rec.Shard, rec.Seq, rec.Level, rec.Path, string(plaintext))
			},
		},
	})
	if err != nil {
		_ = port.Close()
		_ = db.Close()
		return nil, fmt.Errorf("service: open memengine: %w", err)
	}
	eng.SetAnchorHoldCheck(grace.IsNoteHeldFromAnchor)
	offlineMode := netName != "memory" && core.IsOfflineMode(dataDir)
	if relays := resolveSponsorNotarizeRelays(netName, offlineMode, cfg.HubURLs); len(relays) > 0 {
		eng.SetSponsorNotarizeRelays(relays, nil)
	}
	app.Engine = eng
	if netName != "memory" && !offlineMode {
		app.stopAnchor = eng.StartBackgroundAnchoring(ctx, 20*time.Second)
	}

	reqGate := cfg.RequireJudgeGate
	polShard := strings.TrimSpace(cfg.JudgePolicyShard)
	if db != nil {
		frags, fErr := db.ListFragments(memengine.PoliciesShard)
		if fErr != nil {
			log.Printf("nektar-memory: failed to replay judge-policy-gate from __policies__: %v", fErr)
			return nil, fmt.Errorf("replay judge-policy-gate: %w", fErr)
		}
		for i := len(frags) - 1; i >= 0; i-- {
			f := frags[i]
			if f.Forgotten || len(f.Data) == 0 {
				continue
			}
			if len(f.Provenance) == 0 {
				continue
			}
			if hdpBytes, hErr := hex.DecodeString(strings.TrimSpace(f.HDP)); hErr != nil || len(hdpBytes) != 32 || !core.VerifyHDP(f.Data, f.Provenance, hdpBytes) || !core.VerifyProvenanceSignature(f.Data, f.Provenance, "") {
				continue
			}
			var env struct {
				Kind        string `json:"kind"`
				Enabled     bool   `json:"enabled"`
				PolicyShard string `json:"policyShard,omitempty"`
			}
			if json.Unmarshal(f.Data, &env) == nil && env.Kind == "judge-policy-gate" {
				reqGate = reqGate || env.Enabled
				polShard = firstNonEmptyStr(polShard, env.PolicyShard)
				break
			}
		}
	}

	judge := judgebridge.New(judgebridge.Config{
		BaseURL:               cfg.JudgeURL,
		AutoDiscoverCandidate: judgebridge.AutoDiscoverCandidateFor(cfg.JudgeURL, netName, dataDir, cfg.InMemory),
		BearerToken:           cfg.JudgeBearerToken,
		Wallet:                port.WalletInterface(),
		RequirePolicyGate:     reqGate,
		PolicyShard:           polShard,
		Network:               netName,
	})

	disc := discovery.New(eng, cfg.HubURLs, nil)
	bakMgr := backup.NewManager(backup.Config{
		DB:      db,
		Port:    port,
		DataDir: dataDir,
	})

	app.Judge = judge
	app.Backup = bakMgr
	app.Discovery = disc
	return app, nil
}

// SetJudgePolicyGate toggles the fail-closed Rules write/unseal/export gate at runtime
// and persists the setting in SQLite so it survives daemon restarts.
// Returns an error if the gate was locked on via CLI/env -require-judge-gate and caller attempts to disable it.
func (a *App) SetJudgePolicyGate(ctx context.Context, enabled bool, policyShard string) (judgebridge.HealthStatus, error) {
	if a == nil || a.Judge == nil {
		return judgebridge.HealthStatus{}, errors.New("service: judge client unavailable")
	}
	if !enabled && a.Judge.CLIEnforcedGate() {
		return a.Judge.Health(ctx), errors.New("service: policy gate is locked on by CLI/env -require-judge-gate and cannot be disabled over HTTP")
	}
	en, sh := a.Judge.SetPolicyGate(enabled, policyShard)
	if a.Engine != nil {
		if _, _, err := a.Engine.CommitSystemAuditRecord(ctx, memengine.PoliciesShard, "judge-policy-gate", map[string]any{
			"kind": "judge-policy-gate", "enabled": en, "policyShard": sh,
		}, false); err != nil {
			return judgebridge.HealthStatus{}, fmt.Errorf("service: commit judge policy gate fragment: %w", err)
		}
	}
	return a.Judge.Health(ctx), nil
}

// Close cleanly shuts down backup manager, engine, chain port, and SQLite DB.
func (a *App) Close() error {
	if a == nil {
		return nil
	}
	if a.stopAnchor != nil {
		a.stopAnchor()
	}
	if a.Backup != nil {
		a.Backup.Stop()
	}
	if a.Engine != nil {
		_ = a.Engine.Close()
	}
	if a.Port != nil {
		_ = a.Port.Close()
	}
	if a.DB != nil {
		return a.DB.Close()
	}
	return nil
}

// RecallOptions configures universal Space recall combining FTS5 ranking + memengine verification.
type RecallOptions struct {
	ClientID             string   `json:"clientId,omitempty"`
	Space                string   `json:"space,omitempty"`
	Query                string   `json:"query,omitempty"`
	CWD                  string   `json:"cwd,omitempty"`
	ActiveFiles          []string `json:"activeFiles,omitempty"`
	Branch               string   `json:"branch,omitempty"`
	AtCommit             string   `json:"atCommit,omitempty"`
	Limit                int      `json:"limit,omitempty"`
	AllowUnanchoredDraft bool     `json:"allowUnanchoredDraft,omitempty"`
	AnchoredOnly         bool     `json:"anchoredOnly,omitempty"`
	IncludeLocked        bool     `json:"includeLocked,omitempty"`
	IncludeGraph         bool     `json:"includeGraph,omitempty"`
	IncludeSessions      bool     `json:"includeSessions,omitempty"`
	IncludeDiscarded     bool     `json:"includeDiscarded,omitempty"`
	ExcludeStale         bool     `json:"excludeStale,omitempty"`
	AnnotateDrift        bool     `json:"annotateDrift,omitempty"`
	SkipDriftCheck       bool     `json:"skipDriftCheck,omitempty"`
	OwnerView            bool     `json:"ownerView,omitempty"`
	Domain               string   `json:"domain,omitempty"`
	SinceUnix            int64    `json:"sinceUnix,omitempty"`
	UntilUnix            int64    `json:"untilUnix,omitempty"`
	Explain              bool     `json:"explain,omitempty"`
	Stratum              string   `json:"stratum,omitempty"`            // all (default) | primary | verified | agent
	Mode                 string   `json:"mode,omitempty"`               // focused (default) | exhaustive
	Cursor               string   `json:"cursor,omitempty"`             // opaque snapshot-pinned cursor for mode=exhaustive
	Partition            string   `json:"partition,omitempty"`          // optional k/K deterministic subagent partition
	PageBytes            int      `json:"pageBytes,omitempty"`          // byte budget per exhaustive page (default 32768)
	IncludeAnnotations   bool     `json:"includeAnnotations,omitempty"` // attach linked agent/verified notes under primary hits
}

// Recall performs fast FTS5-assisted keyword recall combined with verifiable memengine decryption
// and enforces Space pause/archive and Locked (Level >= 80) boundaries for non-owner clients.
func (a *App) Recall(ctx context.Context, opts RecallOptions) ([]memengine.RecalledFragment, error) {
	return a.recallWithTrace(ctx, opts, nil, nil)
}

func (a *App) recallWithTrace(
	ctx context.Context,
	opts RecallOptions,
	sup *SuppressedRecallSummary,
	sigMap map[string][]memindex.HybridSignal,
) ([]memengine.RecalledFragment, error) {
	limit := opts.Limit
	if limit <= 0 {
		limit = 12
	}
	principal := guard.Principal{Type: "Agent", ID: "local-client", Level: memengine.DefaultPrivateNoteLevel}
	if opts.OwnerView || opts.IncludeLocked {
		principal = memengine.OwnerPrincipal()
	}
	spaces, err := a.resolveCandidateRecallSpaces(ctx, opts, sup)
	if err != nil || len(spaces) == 0 {
		return nil, err
	}
	allowedSpaces := make(map[string]bool, len(spaces))
	for _, sh := range spaces {
		allowedSpaces[sh] = true
	}
	ftsRank := make(map[string]float64)
	hasHybridSignal := strings.TrimSpace(opts.Query) != "" || len(opts.ActiveFiles) > 0 || strings.TrimSpace(opts.CWD) != ""
	if hasHybridSignal && strings.TrimSpace(opts.AtCommit) == "" && !opts.AnchoredOnly {
		if fast, ok := a.recallHybridFastPath(ctx, opts, principal, allowedSpaces, ftsRank, limit, sup, sigMap); ok {
			return a.applyReadPolicyGate(ctx, opts, fast)
		}
	}
	results := a.recallSlowPathSpaces(ctx, spaces, opts, principal, limit, sup)
	sortRecalledByBM25ThenRecency(results, ftsRank)
	if len(results) > limit {
		results = results[:limit]
	}
	if client := strings.TrimSpace(opts.ClientID); client != "" {
		for _, r := range results {
			_ = a.Index.RecordAccess(ctx, memindex.AccessLogRecord{Client: client, Op: "read", Shard: r.Shard, Seq: r.Seq, Tool: "recall"})
		}
	}
	gated, gErr := a.applyReadPolicyGate(ctx, opts, results)
	if gErr != nil {
		return nil, gErr
	}
	return a.applyRecallFreshnessPolicyTraced(ctx, opts, a.enrichRecalledWithGraphAndSessions(ctx, opts, principal, allowedSpaces, gated), sup), nil
}

func (a *App) applyReadPolicyGate(ctx context.Context, opts RecallOptions, results []memengine.RecalledFragment) ([]memengine.RecalledFragment, error) {
	if a.Judge == nil || !a.Judge.PolicyGateEnabled() || opts.OwnerView || opts.IncludeLocked || len(results) == 0 {
		return results, nil
	}
	actor := strings.TrimSpace(opts.ClientID)
	if actor == "" {
		actor = "local-client"
	}
	refs := make([]judgebridge.FragmentReadRef, 0, len(results))
	for _, r := range results {
		refs = append(refs, judgebridge.FragmentReadRef{Space: r.Shard, Seq: r.Seq, Target: fmt.Sprintf("%s#%d", r.Shard, r.Seq)})
	}
	denied, dErr := a.Judge.FilterReadableFragments(ctx, actor, refs)
	if dErr != nil {
		return nil, dErr
	}
	if len(denied) == 0 {
		return results, nil
	}
	kept := make([]memengine.RecalledFragment, 0, len(results))
	for _, r := range results {
		if !denied[fmt.Sprintf("%s#%d", r.Shard, r.Seq)] {
			kept = append(kept, r)
		}
	}
	return kept, nil
}

func (a *App) resolveCandidateRecallSpaces(ctx context.Context, opts RecallOptions, sup *SuppressedRecallSummary) ([]string, error) {
	var spaces []string
	if sp := strings.TrimSpace(opts.Space); sp != "" {
		if !opts.OwnerView && a.Index.GetSpaceState(ctx, sp) != memindex.SpaceActive {
			return nil, nil
		}
		spaces = []string{sp}
	} else {
		all, err := a.Engine.ListUserShards()
		if err != nil {
			return nil, err
		}
		states, _ := a.Index.ListSpaceStates(ctx)
		for _, sh := range all {
			st := states[sh]
			if (!opts.OwnerView && (st == memindex.SpacePaused || st == memindex.SpaceArchived)) || (opts.OwnerView && st == memindex.SpaceArchived) {
				continue
			}
			spaces = append(spaces, sh)
		}
	}
	preCount := len(spaces)
	spaces = a.filterClientSpaces(opts.ClientID, opts.OwnerView, spaces)
	if sup != nil && preCount > len(spaces) {
		sup.SpaceFiltered += preCount - len(spaces)
	}
	return spaces, nil
}

func (a *App) recallSlowPathSpaces(
	ctx context.Context, spaces []string, opts RecallOptions,
	principal guard.Principal, limit int, sup *SuppressedRecallSummary,
) []memengine.RecalledFragment {
	var results []memengine.RecalledFragment
	needsFragMeta := a.DB != nil && (opts.SinceUnix > 0 || opts.UntilUnix > 0 || strings.TrimSpace(opts.Domain) != "" || (strings.TrimSpace(opts.Stratum) != "" && !strings.EqualFold(strings.TrimSpace(opts.Stratum), "all")))
	for _, sh := range spaces {
		recalled, err := a.Engine.Recall(ctx, memengine.RecallInput{
			Shard: sh, Branch: opts.Branch, AtCommit: opts.AtCommit, Query: opts.Query,
			Limit: limit * 2, AllowUnanchoredDraft: !opts.AnchoredOnly, Principal: principal,
		})
		if err != nil {
			continue
		}
		for _, item := range recalled {
			if a.acceptSlowPathItem(ctx, item, opts, needsFragMeta, sup) {
				results = append(results, item)
			}
		}
	}
	return results
}

func (a *App) acceptSlowPathItem(ctx context.Context, item memengine.RecalledFragment, opts RecallOptions, needsFragMeta bool, sup *SuppressedRecallSummary) bool {
	if !opts.OwnerView && a.Index.IsNotePaused(ctx, item.Shard, item.Seq) {
		if sup != nil {
			sup.Paused++
		}
		return false
	}
	if !opts.IncludeLocked && !opts.OwnerView && item.Level >= memengine.LockedNoteLevel {
		if sup != nil {
			sup.LockedWithheld++
		}
		return false
	}
	if needsFragMeta {
		if rec, rErr := a.DB.GetFragment(item.Shard, item.Seq); rErr == nil && rec.Seq > 0 {
			if !checkFragmentDomainAndTime(rec, opts, sup) {
				return false
			}
			if !a.matchesRequestedStratum(ctx, rec, opts.Stratum) {
				return false
			}
		}
	}
	return true
}

func sortRecalledByBM25ThenRecency(results []memengine.RecalledFragment, ftsRank map[string]float64) {
	sort.SliceStable(results, func(i, j int) bool {
		ki := fmt.Sprintf("%s#%d", results[i].Shard, results[i].Seq)
		kj := fmt.Sprintf("%s#%d", results[j].Shard, results[j].Seq)
		ri, oki := ftsRank[ki]
		rj, okj := ftsRank[kj]
		if oki != okj {
			return oki
		}
		if oki && okj && ri != rj {
			return ri < rj
		}
		return results[i].CreatedAt > results[j].CreatedAt
	})
}

// Remember commits a note into a Git-versioned Space, indexes it in FTS5 (unless Locked), and logs access.
func (a *App) Remember(ctx context.Context, clientID string, in memengine.RememberInput) (*memengine.RememberResult, error) {
	if strings.TrimSpace(in.Shard) == "" {
		in.Shard = memengine.PersonalSpace
	}
	if !a.clientAllowsSpace(clientID, in.Shard, false) {
		return nil, fmt.Errorf("service: agent %q is not permitted to access Space %q (update Space permissions in 6 Agents)", clientID, in.Shard)
	}
	if strings.TrimSpace(in.Class) == "" && !isTrustedHumanOrSystemWriter(clientID) && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(clientID)), "import:") {
		in.Class = "agent_note"
	}
	if in.Class == "agent_note" && strings.TrimSpace(in.Path) == "" {
		in.PreserveTree = true
	}
	in.Level = memengine.ResolveUserNoteLevel(in.Level, in.Public, in.BorgGroup, in.Level >= memengine.LockedNoteLevel)
	if in.Level >= memengine.LockedNoteLevel {
		in.PreserveTree = true
	}
	if err := a.enforceUntrustedChannelShield(clientID, &in); err != nil {
		return nil, err
	}
	if err := a.enforceRememberPrimarySupersedeGuard(ctx, clientID, &in); err != nil {
		return nil, err
	}
	if err := a.enforcePrimaryPathShadowGuard(ctx, clientID, &in); err != nil {
		return nil, err
	}
	if err := a.checkAndNormalizeBrainWrite(ctx, &in); err != nil {
		return nil, err
	}
	authConflictSeq, err := a.enforceAuthorityConflictsOnRemember(ctx, clientID, &in, false)
	if err != nil {
		return nil, err
	}
	if a.Judge != nil && a.Judge.PolicyGateEnabled() {
		actor := strings.TrimSpace(clientID)
		if ch, untrusted := classifyUntrustedChannel(clientID, in.Source); untrusted {
			actor = ch
		} else if actor == "" {
			actor = "owner"
		}
		if _, err := a.Judge.CheckPolicyGate(ctx, "write", actor, in.Shard, in.Path); err != nil {
			return nil, err
		}
	}
	if err := a.siphonInlineLocksOnRemember(ctx, &in); err != nil {
		return nil, err
	}
	if err := a.harvestInlineDoorsOnRemember(ctx, &in); err != nil {
		return nil, err
	}
	autoSup := a.attachAutoSupersessionEdges(ctx, clientID, &in)
	if strings.TrimSpace(in.Source) == "" && strings.TrimSpace(clientID) != "" {
		in.Source = strings.TrimSpace(clientID)
	}
	a.stampCanonicalEpistemicModality(clientID, &in)
	res, err := a.Engine.Remember(ctx, in)
	if err != nil {
		return nil, err
	}
	a.pruneSupersededFromIndex(ctx, res.Shard, autoSup)
	a.recordRememberedEpistemicBasis(ctx, clientID, in, res)
	a.autoSyncRememberedNoteToJudge(ctx, clientID, in, res)
	if authConflictSeq > 0 {
		a.recordAuthorityConflict(ctx, res.Shard, res.Seq, authConflictSeq)
		a.logDefenseEvent(ctx, res.Shard, clientID, "authority_prose_conflict", fmt.Sprintf("fragment %s#%d flagged against Authority #%d", res.Shard, res.Seq, authConflictSeq), false)
	}
	if client := strings.TrimSpace(clientID); client != "" {
		_ = a.Index.RecordAccess(ctx, memindex.AccessLogRecord{
			Client: client,
			Op:     "write",
			Shard:  res.Shard,
			Seq:    res.Seq,
			Tool:   "remember",
		})
	}
	return res, nil
}

// SyncMarkdownFactsToJudge extracts structured YAML frontmatter, ```nektar-facts blocks, AND canonical
// iLang v5.0 blocks (::FACT, ::STATE, ::DECIDE, ::BOUNDARY, ::EXCLUDE, ::RULE, [VERB:...]) from a disk or
// Space Markdown file and pushes both typed facts/assertions and Public-zone boundaries/rules to Rules.
func (a *App) SyncMarkdownFactsToJudge(ctx context.Context, filePath, shardOverride string, anchor bool) (*judgebridge.SyncFactsResult, *judgebridge.ExtractedMarkdownFacts, error) {
	return a.SyncMarkdownFactsToJudgeExt(ctx, "", filePath, shardOverride, anchor)
}

// SyncMarkdownFactsToJudgeExt accepts an optional Context space name so virtual Space files
// (such as "soul/soul.md" or "memory/policy.md") can be compiled and synced without a local disk checkout.
func (a *App) SyncMarkdownFactsToJudgeExt(ctx context.Context, space, filePath, shardOverride string, anchor bool) (*judgebridge.SyncFactsResult, *judgebridge.ExtractedMarkdownFacts, error) {
	if a.Judge == nil || !a.Judge.Configured() {
		return nil, nil, errors.New("service: nektar Rules (:18420) URL is not configured (set --judge-url or NEKTAR_JUDGE_URL)")
	}
	var raw []byte
	sourceLabel := strings.TrimSpace(filePath)
	if sourceLabel != "" {
		if diskBytes, rErr := os.ReadFile(sourceLabel); rErr == nil {
			raw = diskBytes
			absPath, _ := filepath.Abs(sourceLabel)
			sourceLabel = filepath.ToSlash(filepath.Base(absPath))
		} else {
			sp := strings.TrimSpace(space)
			if sp == "" {
				sp = memengine.PersonalSpace
			}
			mdText, _, _ := a.loadSpaceContextForProvenance(ctx, sp, "main", sourceLabel)
			if strings.TrimSpace(mdText) == "" {
				return nil, nil, rErr
			}
			raw = []byte(mdText)
			sourceLabel = filepath.ToSlash(sourceLabel)
		}
	} else if strings.TrimSpace(space) != "" {
		sp := strings.TrimSpace(space)
		recalled, rErr := a.Engine.Recall(ctx, memengine.RecallInput{
			Shard:                sp,
			Branch:               "main",
			Limit:                256,
			AllowUnanchoredDraft: true,
			Principal:            memengine.OwnerPrincipal(),
		})
		if rErr != nil {
			return nil, nil, rErr
		}
		files, _ := reconstructSpaceFiles(recalled)
		var sb strings.Builder
		for relP, content := range files {
			p := strings.ToLower(filepath.ToSlash(relP))
			if strings.HasPrefix(p, "memory/imports/") || strings.HasPrefix(p, "handoff/archive/") || strings.HasPrefix(p, "log/") {
				continue
			}
			sb.WriteString(content)
			sb.WriteString("\n")
		}
		raw = []byte(sb.String())
		sourceLabel = sp + ":space"
	} else {
		return nil, nil, errors.New("service: filePath or space is required")
	}

	extracted := judgebridge.ExtractFrontmatterFacts(raw)
	targetShard := strings.TrimSpace(shardOverride)
	if targetShard == "" {
		targetShard = extracted.Shard
	}
	if targetShard == "" && strings.TrimSpace(space) != "" {
		targetShard = strings.TrimSpace(space)
	}
	if targetShard == "" {
		return nil, &extracted, errors.New("service: no nektar_shard specified in Markdown frontmatter or --shard flag")
	}

	hasILangDecls := len(extracted.Assertions) > 0 ||
		len(extracted.GroundAtomsL0) > 0 ||
		len(extracted.LawBookRulesL0) > 0 ||
		len(extracted.LawBookRulesTier) > 0 ||
		len(extracted.PolicyDAGRules) > 0
	hasPlainAtoms := len(extracted.Atoms) > 0
	if !hasPlainAtoms && !hasILangDecls {
		return nil, &extracted, errors.New("service: no structured nektar_facts, ```nektar-facts atoms, or canonical iLang ::FACT/::BOUNDARY/::RULE blocks found")
	}

	annotation := fmt.Sprintf("source_md=%s", sourceLabel)
	summary := &judgebridge.SyncFactsResult{
		Shard: targetShard,
		Path:  sourceLabel,
		Tier:  extracted.Tier,
	}

	// Trap 3 Zero-Trust Rule: Whenever the Space Markdown file contains canonical iLang blocks
	// (especially L0 ::BOUNDARY / ::EXCLUDE / ::RULE in soul/soul.md), transmit the RAW Markdown +
	// OwnerPubHex to the Rules' POST /v1/lawbook/{shard}/sync-ilang endpoint so the Rules itself
	// verifies the BRC-100 ECDSA signature on every L0 governance block!
	if hasILangDecls {
		ownerPub := ""
		if a.Port != nil {
			ownerPub, _ = a.Port.SigningPubKeyHex(ctx)
		}
		provenanceSpace := strings.TrimSpace(space)
		if provenanceSpace == "" {
			provenanceSpace = targetShard
		}
		vRes, vErr := a.Judge.SyncVerifiedILang(ctx, judgebridge.SyncVerifiedILangRequest{
			Shard:       targetShard,
			Space:       provenanceSpace,
			Domain:      extracted.Domain,
			Tier:        extracted.Tier,
			Path:        sourceLabel,
			OwnerPubHex: ownerPub,
			RawMarkdown: string(raw),
			Anchor:      anchor && !hasPlainAtoms,
		})
		if vErr != nil {
			return nil, &extracted, vErr
		}
		if vRes != nil {
			*summary = *vRes
			summary.Path = sourceLabel
		}
	}

	// Also sync any explicit YAML frontmatter `nektar_facts` / fenced ```nektar-facts ground atoms.
	if hasPlainAtoms {
		fRes, fErr := a.Judge.SyncFacts(ctx, judgebridge.SyncFactsRequest{
			Shard:      targetShard,
			Domain:     extracted.Domain,
			Tier:       extracted.Tier,
			Path:       sourceLabel,
			Atoms:      extracted.Atoms,
			Annotation: annotation,
			Anchor:     anchor,
		})
		if fErr != nil {
			return nil, &extracted, fErr
		}
		if fRes != nil {
			summary.Seq = fRes.Seq
			summary.Epoch = fRes.Epoch
			summary.ABoxRoot = fRes.ABoxRoot
			if fRes.RulesRoot != "" {
				summary.RulesRoot = fRes.RulesRoot
			}
			if fRes.AnchorTxID != "" {
				summary.AnchorTxID = fRes.AnchorTxID
			}
		}
	}
	return summary, &extracted, nil
}

// ExportSpaceArchive exports a Space branch as a canonical "nektar-memory-packet" (with full
// per-fragment origins, parent refs, and signed TransferHop lineage), stored in CHIRP as well.
func (a *App) ExportSpaceArchive(ctx context.Context, space, branch, actor string, includePrivate bool) ([]byte, *memengine.PacketExportResult, error) {
	principal := memengine.ShareablePacketPrincipal()
	if includePrivate {
		if a.Judge != nil && a.Judge.PolicyGateEnabled() {
			if actor == "" {
				actor = "owner"
			}
			if _, err := a.Judge.CheckPolicyGate(ctx, "export", actor, space, branch); err != nil {
				return nil, nil, err
			}
		}
		principal = memengine.OwnerPrincipal()
	}
	res, _, rawBytes, err := a.Engine.ExportMemoryPacket(ctx, memengine.ForwardMemoryPacketOpts{
		Repo:         space,
		Branch:       branch,
		Principal:    &principal,
		DisallowBorg: !includePrivate,
		OwnerSync:    includePrivate,
		StoreInChirp: true,
	})
	if err != nil {
		return nil, nil, err
	}
	return rawBytes, res, nil
}

// ExportFlatMarkdown exports a Space branch as a single readable Markdown document (Public + Context only; never Vault).
func (a *App) ExportFlatMarkdown(ctx context.Context, space, branch string) ([]byte, error) {
	if a.Judge != nil && a.Judge.PolicyGateEnabled() {
		if _, err := a.Judge.CheckPolicyGate(ctx, "export", "owner", space, branch); err != nil {
			return nil, err
		}
	}
	workingPrincipal := guard.Principal{Type: "Owner", ID: "flat-md-export", Level: memengine.LockedNoteLevel - 1}
	_, capObj, _, err := a.Engine.ExportMemoryPacket(ctx, memengine.ForwardMemoryPacketOpts{
		Repo:      space,
		Branch:    branch,
		Principal: &workingPrincipal,
	})
	if err != nil {
		return nil, err
	}
	var sb strings.Builder
	sb.WriteString("# " + space + " (" + branch + ")\n\n")
	keys := make([]string, 0, len(capObj.Blobs))
	for k := range capObj.Blobs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b := capObj.Blobs[k]
		if b.Redacted || len(b.Inline) == 0 {
			continue
		}
		sb.WriteString("## " + b.Path + "\n\n")
		sb.Write(b.Inline)
		sb.WriteString("\n\n---\n\n")
	}
	return []byte(sb.String()), nil
}

// VerifyResult unifies offline verification across standard nektarr1.* receipt tokens and .md files.
type VerifyResult struct {
	OK               bool                             `json:"ok"`
	Kind             string                           `json:"kind"` // receipt | markdown | bundle
	Verdict          string                           `json:"verdict"`
	Reason           string                           `json:"reason,omitempty"`
	ReceiptVerify    *memengine.ReceiptVerification   `json:"receiptVerify,omitempty"`
	EmbeddedReceipts []judgebridge.EmbeddedReceiptRef `json:"embeddedReceipts,omitempty"`
	TruthNote        string                           `json:"truthNote"`
}

// VerifyArchiveBytes verifies a standard JSON shard bundle offline using memrepo.VerifyMemoryPacketStream.
func (a *App) VerifyArchiveBytes(ctx context.Context, rawBytes []byte) (*VerifyResult, error) {
	_, rep, err := memrepo.VerifyMemoryPacketStream(ctx, bytes.NewReader(rawBytes), memrepo.PacketVerifyOpts{
		MemoryMode: true,
	})
	if err != nil || rep == nil || !rep.OK {
		reason := "invalid JSON bundle"
		if err != nil {
			reason = err.Error()
		} else if rep != nil && rep.Reason != "" {
			reason = rep.Reason
		}
		return &VerifyResult{ //nolint:nilerr // structured red VerifyResult
			OK:        false,
			Kind:      "bundle",
			Verdict:   "red",
			Reason:    reason,
			TruthNote: receipt.TruthNote,
		}, nil
	}
	return &VerifyResult{
		OK:        true,
		Kind:      "bundle",
		Verdict:   "green",
		TruthNote: receipt.TruthNote,
	}, nil
}

// VerifyToken verifies a nektarr1.* receipt token locally (and falls back to connected nektar Judge if needed).
func (a *App) VerifyToken(ctx context.Context, token string) (*VerifyResult, error) {
	return a.verifyToken(ctx, token, true)
}

// VerifyTokenLocalOnly verifies a nektarr1.* receipt strictly against this daemon's local SQLite store
// (never hopping back to nektar Judge — prevents companion verification ping-pong loops).
func (a *App) VerifyTokenLocalOnly(ctx context.Context, token string) (*VerifyResult, error) {
	return a.verifyToken(ctx, token, false)
}

func (a *App) verifyToken(ctx context.Context, token string, allowJudgeFallback bool) (*VerifyResult, error) {
	tok := strings.TrimSpace(token)
	ver, err := a.Engine.VerifyReceipt(ctx, tok)
	if err == nil && ver != nil && ver.OK {
		return &VerifyResult{
			OK:            true,
			Kind:          "receipt",
			Verdict:       ver.Verdict,
			Reason:        ver.Reason,
			ReceiptVerify: ver,
			TruthNote:     receipt.TruthNote,
		}, nil
	}
	// If local store does not hold this receipt (e.g. Rules verdict receipt), delegate to connected nektar daemon!
	if allowJudgeFallback && a.Judge != nil && a.Judge.Configured() {
		if remote, rErr := a.Judge.VerifyRemote(ctx, tok); rErr == nil && remote != nil {
			ok, _ := remote["ok"].(bool)
			vd, _ := remote["verdict"].(string)
			rs, _ := remote["reason"].(string)
			rv := remoteMapToReceiptVerification(tok, remote)
			return &VerifyResult{
				OK:            ok,
				Kind:          "receipt",
				Verdict:       vd,
				Reason:        rs,
				ReceiptVerify: rv,
				TruthNote:     receipt.TruthNote,
			}, nil
		}
	}
	if err != nil {
		return &VerifyResult{OK: false, Kind: "receipt", Verdict: "red", Reason: err.Error(), TruthNote: receipt.TruthNote}, nil //nolint:nilerr // structured red VerifyResult is returned instead of RPC error
	}
	return &VerifyResult{
		OK:            ver.OK,
		Kind:          "receipt",
		Verdict:       ver.Verdict,
		Reason:        ver.Reason,
		ReceiptVerify: ver,
		TruthNote:     receipt.TruthNote,
	}, nil
}

// VerifyMarkdownFile scans a .md file for embedded nektarr1.* / nektarp1.* tokens and verifies each found receipt.
func (a *App) VerifyMarkdownFile(ctx context.Context, mdBytes []byte) (*VerifyResult, error) {
	refs := judgebridge.ExtractEmbeddedReceipts(mdBytes)
	if len(refs) == 0 {
		return &VerifyResult{
			OK:        true,
			Kind:      "markdown",
			Verdict:   "none",
			Reason:    "no embedded nektarr1.* or nektarp1.* proof tokens found in Markdown document",
			TruthNote: receipt.TruthNote,
		}, nil
	}
	allOK := true
	var lastReason string
	for _, ref := range refs {
		if ref.Kind == "receipt" {
			vr, _ := a.VerifyToken(ctx, ref.Token)
			if vr == nil || !vr.OK {
				allOK = false
				if vr != nil {
					lastReason = vr.Reason
				}
			}
		}
	}
	verdict := "green"
	if !allOK {
		verdict = "red"
	}
	return &VerifyResult{
		OK:               allOK,
		Kind:             "markdown",
		Verdict:          verdict,
		Reason:           lastReason,
		EmbeddedReceipts: refs,
		TruthNote:        receipt.TruthNote,
	}, nil
}

// Ingest runs universal folder/file ingestion via internal/ingest gated by the Rules write policy,
// Secret Door harvesting, and Judge auto-sync on every committed fragment.
func (a *App) Ingest(ctx context.Context, req ingest.Request) (*ingest.Result, error) {
	if a.Judge != nil && a.Judge.PolicyGateEnabled() {
		repo := strings.TrimSpace(req.Repo)
		if repo == "" {
			repo = memengine.PersonalSpace
		}
		if _, err := a.Judge.CheckPolicyGate(ctx, "write", "ingest", repo, req.Source); err != nil {
			return nil, err
		}
	}
	svc := ingest.NewService(a.Engine).WithWriteHooks(
		func(hctx context.Context, in *memengine.RememberInput) error {
			if a.Judge != nil && a.Judge.PolicyGateEnabled() {
				if _, gErr := a.Judge.CheckPolicyGate(hctx, "write", "ingest", in.Shard, in.Path); gErr != nil {
					return gErr
				}
			}
			if in.Class != materialize.LockVaultClass && in.Class != materialize.DocSpineClass {
				in.Modality = epistemic.EpistemicModality(epistemic.StratumPrimary)
				if err := a.harvestInlineDoorsOnRemember(hctx, in); err != nil {
					return err
				}
			}
			return nil
		},
		func(hctx context.Context, in memengine.RememberInput, res *memengine.RememberResult) {
			if in.Class != materialize.LockVaultClass && in.Class != materialize.DocSpineClass && res != nil {
				a.recordRememberedEpistemicBasis(hctx, "ingest", in, res)
				a.autoSyncRememberedNoteToJudge(hctx, "ingest", in, res)
			}
		},
	)
	return svc.Run(ctx, req)
}

// ImportSource imports a Markdown or plain text file into a Space (ZIP imports removed).
func (a *App) ImportSource(ctx context.Context, sourcePath, space string, dryRun bool) (*importer.ImportReport, error) {
	raw, err := os.ReadFile(sourcePath)
	if err != nil {
		return nil, err
	}
	ext := strings.ToLower(filepath.Ext(sourcePath))
	if ext == ".zip" {
		return nil, errors.New("import: .zip archives are no longer supported; pass Markdown (.md), JSON, or plain text")
	}
	targetSpace := strings.TrimSpace(space)
	if targetSpace == "" {
		targetSpace = memengine.PersonalSpace
	}
	var cands []importer.CandidateNote
	if ext == ".md" || ext == ".markdown" || ext == ".mdc" {
		cands = importer.ParseMarkdownRuleFile(filepath.Base(sourcePath), string(raw), targetSpace, "file:"+filepath.Base(sourcePath), false)
	} else {
		cands = importer.ParsePlainTextNotesWithSource(string(raw), targetSpace, "file:"+filepath.Base(sourcePath))
	}
	return importer.CommitCandidates(ctx, appImportStore{app: a, source: "file"}, importer.FormatText, cands, []string{sourcePath}, dryRun)
}

type appImportStore struct {
	app    *App
	source string
}

func (s appImportStore) Recall(ctx context.Context, in memengine.RecallInput) ([]memengine.RecalledFragment, error) {
	return s.app.Engine.Recall(ctx, in)
}

func (s appImportStore) Remember(ctx context.Context, in memengine.RememberInput) (*memengine.RememberResult, error) {
	return s.app.Remember(ctx, "import:"+s.source, in)
}

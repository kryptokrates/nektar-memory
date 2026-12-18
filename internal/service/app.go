package service

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/kryptokrates/nektar-core/archive"
	"github.com/kryptokrates/nektar-core/backup"
	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/discovery"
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
	"github.com/kryptokrates/nektar-memory/internal/mdsync"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

// Config configures a standalone nektar-memory application instance.
type Config struct {
	DataDir           string
	Network           string // main | testnet | memory
	WalletMode        string // embedded | client
	VerifyBaseURL     string
	HubURLs           []string
	JudgeURL          string
	JudgeBearerToken  string
	RequireJudgeGate  bool
	JudgePolicyShard  string
	InMemory          bool
}

// App is the top-level universal Markdown memory service composing nektar-core's
// verifiable engine with SQLite FTS5 indexing, AST Markdown sync, ingestion,
// directive undo grace queues, and the optional Nektar Robot Judge bridge.
type App struct {
	DataDir   string
	Network   string
	DB        *store.DB
	Port      *chain.Port
	Engine    *memengine.Service
	Index     *memindex.Index
	Grace     *extract.GraceQueue
	Judge     *judgebridge.Client
	Backup    *backup.Manager
	Discovery *discovery.Service
	Bus       *eventbus.Bus
	Objects   bstack.ObjectStore

	mu      sync.Mutex
	watches map[string]context.CancelFunc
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

	chainCfg := chain.Config{
		Network:    netName,
		DataDir:    dataDir,
		WalletMode: strings.TrimSpace(cfg.WalletMode),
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
		watches: make(map[string]context.CancelFunc),
	}

	verifyBase := strings.TrimSpace(cfg.VerifyBaseURL)
	if verifyBase == "" {
		verifyBase = strings.TrimSpace(os.Getenv("NEKTAR_VERIFY_URL"))
	}
	if verifyBase == "" && (netName == "main" || netName == "testnet") {
		judgeBase := strings.TrimSpace(os.Getenv("NEKTAR_JUDGE_URL"))
		if judgeBase == "" {
			if netName == "testnet" {
				judgeBase = "http://127.0.0.1:18430"
			} else {
				judgeBase = "http://127.0.0.1:18420"
			}
		}
		verifyBase = strings.TrimRight(judgeBase, "/") + "/verify#"
	}

	eng, err := memengine.New(db, port, bstack.NewGroupRegistry(), objStore, memengine.Config{
		VerifyBaseURL: verifyBase,
		ModelID:       receipt.ModelIdentity{Kind: "local", Provider: "nektar-memory", Release: "v0.1"},
		EventBus:      bus,
		Hooks: memengine.Hooks{
			CheckRememberConsistency: func(hctx context.Context, in memengine.RememberInput, _ []core.RefinementEdge) error {
				cp := in
				return app.checkAndNormalizeBrainWrite(hctx, &cp)
			},
			AfterRemember: func(hctx context.Context, rec store.FragmentRecord, plaintext []byte) {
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
	if netName != "memory" {
		sponsorEnv := strings.TrimSpace(os.Getenv("NEKTAR_NOTARIZE_URL"))
		if sponsorEnv == "" {
			sponsorEnv = strings.TrimSpace(os.Getenv("NEKTAR_SPONSOR_NOTARIZE_URL"))
		}
		var sponsorRelays []string
		if strings.EqualFold(sponsorEnv, "off") || strings.EqualFold(sponsorEnv, "none") {
			sponsorRelays = nil
		} else if sponsorEnv != "" {
			sponsorRelays = []string{sponsorEnv}
		} else if len(cfg.HubURLs) > 0 {
			sponsorRelays = append(sponsorRelays, cfg.HubURLs...)
		} else if seeds := discovery.DefaultSeedHosts(netName); len(seeds) > 0 {
			sponsorRelays = append(sponsorRelays, seeds...)
		}
		if len(sponsorRelays) > 0 {
			eng.SetSponsorNotarizeRelays(sponsorRelays, nil)
		}
	}
	app.Engine = eng

	const judgePolicyGateKVKey = "judge_policy_gate_v1"
	reqGate := cfg.RequireJudgeGate
	polShard := strings.TrimSpace(cfg.JudgePolicyShard)
	if db != nil {
		var saved struct {
			Enabled     bool   `json:"enabled"`
			PolicyShard string `json:"policyShard,omitempty"`
		}
		if ok, gErr := db.GetJSON(judgePolicyGateKVKey, &saved); gErr == nil && ok {
			if !reqGate {
				reqGate = saved.Enabled
			}
			if polShard == "" && strings.TrimSpace(saved.PolicyShard) != "" {
				polShard = strings.TrimSpace(saved.PolicyShard)
			}
		}
	}

	judge := judgebridge.New(judgebridge.Config{
		BaseURL:           cfg.JudgeURL,
		BearerToken:       cfg.JudgeBearerToken,
		Wallet:            port.WalletInterface(),
		RequirePolicyGate: reqGate,
		PolicyShard:       polShard,
		Network:           netName,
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
	if !cfg.InMemory {
		app.resumeAttachedVaults(ctx)
	}
	return app, nil
}

// SetJudgePolicyGate toggles the fail-closed Robot Judge write/unseal/export gate at runtime
// and persists the setting in SQLite so it survives daemon restarts.
func (a *App) SetJudgePolicyGate(ctx context.Context, enabled bool, policyShard string) (judgebridge.HealthStatus, error) {
	if a == nil || a.Judge == nil {
		return judgebridge.HealthStatus{}, errors.New("service: judge client unavailable")
	}
	en, sh := a.Judge.SetPolicyGate(enabled, policyShard)
	if a.DB != nil {
		if err := a.DB.SetJSON("judge_policy_gate_v1", map[string]any{
			"enabled":     en,
			"policyShard": sh,
		}); err != nil {
			return judgebridge.HealthStatus{}, fmt.Errorf("service: persist judge policy gate: %w", err)
		}
	}
	return a.Judge.Health(ctx), nil
}

// Close cleanly shuts down watchers, backup manager, engine, chain port, and SQLite DB.
func (a *App) Close() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	for k, cancel := range a.watches {
		cancel()
		delete(a.watches, k)
	}
	a.mu.Unlock()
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
	ClientID             string `json:"clientId,omitempty"`
	Space                string `json:"space,omitempty"`
	Query                string `json:"query,omitempty"`
	Branch               string `json:"branch,omitempty"`
	AtCommit             string `json:"atCommit,omitempty"`
	Limit                int    `json:"limit,omitempty"`
	AllowUnanchoredDraft bool   `json:"allowUnanchoredDraft,omitempty"`
	IncludeLocked        bool   `json:"includeLocked,omitempty"`
	IncludeGraph         bool   `json:"includeGraph,omitempty"`
	IncludeSessions      bool   `json:"includeSessions,omitempty"`
	IncludeDiscarded     bool   `json:"includeDiscarded,omitempty"`
	OwnerView            bool   `json:"ownerView,omitempty"`
}

// Recall performs fast FTS5-assisted keyword recall combined with verifiable memengine decryption
// and enforces Space pause/archive and Locked (Level >= 80) boundaries for non-owner clients.
func (a *App) Recall(ctx context.Context, opts RecallOptions) ([]memengine.RecalledFragment, error) {
	limit := opts.Limit
	if limit <= 0 {
		limit = 12
	}
	principal := guard.Principal{Type: "Agent", ID: "local-client", Level: memengine.DefaultPrivateNoteLevel}
	if opts.OwnerView || opts.IncludeLocked {
		principal = memengine.OwnerPrincipal()
	}

	// Determine candidate Spaces.
	var spaces []string
	if sp := strings.TrimSpace(opts.Space); sp != "" {
		st := a.Index.GetSpaceState(ctx, sp)
		if !opts.OwnerView && st != memindex.SpaceActive {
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
			if !opts.OwnerView && (st == memindex.SpacePaused || st == memindex.SpaceArchived) {
				continue
			}
			if opts.OwnerView && st == memindex.SpaceArchived {
				continue
			}
			spaces = append(spaces, sh)
		}
	}

	// Fast path: when querying keywords on the active head (no commit time-travel and not an owner
	// searching Locked L80 vault notes which are intentionally excluded from FTS5), use SQLite FTS5
	// to locate exact candidate (shard, seq) hits in <1ms and decrypt ONLY those candidates instead
	// of linearly decrypting every CLKA envelope in the Space.
	allowedSpaces := make(map[string]bool, len(spaces))
	for _, sh := range spaces {
		allowedSpaces[sh] = true
	}
	ftsRank := make(map[string]float64)
	branchNorm := strings.TrimSpace(opts.Branch)
	useFTSFastPath := strings.TrimSpace(opts.Query) != "" &&
		strings.TrimSpace(opts.AtCommit) == "" &&
		(branchNorm == "" || branchNorm == "main") &&
		!opts.IncludeLocked

	if q := strings.TrimSpace(opts.Query); q != "" && strings.TrimSpace(opts.AtCommit) == "" {
		if hits, err := a.Index.SearchFTS(ctx, q, strings.TrimSpace(opts.Space), limit*4); err == nil && len(hits) > 0 {
			for _, h := range hits {
				ftsRank[fmt.Sprintf("%s#%d", h.Shard, h.Seq)] = h.Rank
			}
			if useFTSFastPath {
				type branchMainFilter struct {
					blobs        map[string]bool
					pathSHA      map[string]bool
					ancestrySeqs map[int64]bool
					hasTree      bool
				}
				branchFilters := make(map[string]branchMainFilter, len(allowedSpaces))
				getMainFilter := func(sh string) branchMainFilter {
					if bf, ok := branchFilters[sh]; ok {
						return bf
					}
					blobs, pathSHA, anc, hasTree, _ := a.Engine.ActiveBranchFilter(ctx, sh, "main")
					bf := branchMainFilter{blobs: blobs, pathSHA: pathSHA, ancestrySeqs: anc, hasTree: hasTree}
					branchFilters[sh] = bf
					return bf
				}
				seen := make(map[string]bool, len(hits))
				fastResults := make([]memengine.RecalledFragment, 0, limit)
				for _, h := range hits {
					if len(fastResults) >= limit {
						break
					}
					if !allowedSpaces[h.Shard] {
						continue
					}
					key := fmt.Sprintf("%s#%d", h.Shard, h.Seq)
					if seen[key] {
						continue
					}
					seen[key] = true
					if !opts.OwnerView && a.Index.IsNotePaused(ctx, h.Shard, h.Seq) {
						continue
					}
					rec, gErr := a.DB.GetFragment(h.Shard, h.Seq)
					if gErr != nil || rec.Seq == 0 || rec.Forgotten || rec.Class == "retraction" {
						continue
					}
					// Strictly enforce main TreeObject isolation so unmerged side-branch edits never leak via FTS5.
					bf := getMainFilter(rec.Shard)
					if bf.hasTree {
						inTree := (rec.BlobHash != "" && bf.blobs[rec.BlobHash]) ||
							(rec.Path != "" && rec.ContentSHA256 != "" && bf.pathSHA[rec.Path+"\x00"+strings.ToLower(rec.ContentSHA256)])
						if !inTree {
							continue
						}
					}
					if !opts.IncludeLocked && !opts.OwnerView && rec.Level >= memengine.LockedNoteLevel {
						continue
					}
					if supSeq, sErr := a.DB.SupersededBy(rec.Shard, rec.Seq); sErr == nil && supSeq > 0 {
						// Ignore cross-branch supersedes edges whose superseding seq is not in main's ancestry.
						if !bf.hasTree || len(bf.ancestrySeqs) == 0 || bf.ancestrySeqs[supSeq] {
							continue
						}
					}
					plain, opened := a.Engine.OpenFragmentPlaintext(ctx, rec, memengine.OpenPlaintextOpts{
						Principal: principal,
					})
					if !opened {
						continue
					}
					fastResults = append(fastResults, memengine.RecalledFragment{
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
						MatchMode:    "fts5",
						CreatedAt:    rec.CreatedAt,
					})
				}
				if len(fastResults) > 0 {
					if client := strings.TrimSpace(opts.ClientID); client != "" {
						sh := strings.TrimSpace(opts.Space)
						if sh == "" {
							sh = "*"
						}
						_ = a.Index.RecordAccess(ctx, memindex.AccessLogRecord{
							Client: client,
							Op:     "read",
							Shard:  sh,
							Tool:   "recall",
						})
					}
					return a.enrichRecalledWithGraphAndSessions(ctx, opts, principal, allowedSpaces, fastResults), nil
				}
			}
		}
	}

	var results []memengine.RecalledFragment
	for _, sh := range spaces {
		recalled, err := a.Engine.Recall(ctx, memengine.RecallInput{
			Shard:                sh,
			Branch:               opts.Branch,
			AtCommit:             opts.AtCommit,
			Query:                opts.Query,
			Limit:                limit * 2,
			AllowUnanchoredDraft: opts.AllowUnanchoredDraft || true,
			Principal:            principal,
		})
		if err != nil {
			continue
		}
		for _, item := range recalled {
			if !opts.OwnerView && a.Index.IsNotePaused(ctx, item.Shard, item.Seq) {
				continue
			}
			if !opts.IncludeLocked && !opts.OwnerView && item.Level >= memengine.LockedNoteLevel {
				continue
			}
			results = append(results, item)
		}
	}

	// Boost FTS5 BM25 hits to the top while preserving recency tie-breaking.
	sort.SliceStable(results, func(i, j int) bool {
		ki := fmt.Sprintf("%s#%d", results[i].Shard, results[i].Seq)
		kj := fmt.Sprintf("%s#%d", results[j].Shard, results[j].Seq)
		ri, oki := ftsRank[ki]
		rj, okj := ftsRank[kj]
		if oki != okj {
			return oki
		}
		if oki && okj && ri != rj {
			return ri < rj // SQLite bm25() is more negative for stronger matches
		}
		return results[i].CreatedAt > results[j].CreatedAt
	})
	if len(results) > limit {
		results = results[:limit]
	}

	if client := strings.TrimSpace(opts.ClientID); client != "" {
		for _, r := range results {
			_ = a.Index.RecordAccess(ctx, memindex.AccessLogRecord{
				Client: client,
				Op:     "read",
				Shard:  r.Shard,
				Seq:    r.Seq,
				Tool:   "recall",
			})
		}
	}
	return a.enrichRecalledWithGraphAndSessions(ctx, opts, principal, allowedSpaces, results), nil
}

// Remember commits a note into a Git-versioned Space, indexes it in FTS5 (unless Locked), and logs access.
func (a *App) Remember(ctx context.Context, clientID string, in memengine.RememberInput) (*memengine.RememberResult, error) {
	if strings.TrimSpace(in.Shard) == "" {
		in.Shard = memengine.PersonalSpace
	}
	in.Level = memengine.ResolveUserNoteLevel(in.Level, in.Public, in.BorgGroup, in.Level >= memengine.LockedNoteLevel)
	if err := a.checkAndNormalizeBrainWrite(ctx, &in); err != nil {
		return nil, err
	}
	if a.Judge != nil && a.Judge.PolicyGateEnabled() {
		actor := strings.TrimSpace(clientID)
		if actor == "" {
			actor = "owner"
		}
		if _, err := a.Judge.CheckPolicyGate(ctx, "write", actor, in.Shard, in.Path); err != nil {
			return nil, err
		}
	}
	res, err := a.Engine.Remember(ctx, in)
	if err != nil {
		return nil, err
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
	a.projectNoteToAttachedVault(ctx, res.Shard, in.Branch, res.Path, in.Text, in.Level)
	return res, nil
}

// SyncWorkspace runs CommonMark AST section delta sync and [!LOCK] vault siphoning over rootDir.
func (a *App) SyncWorkspace(ctx context.Context, rootDir, space, branch string) (*mdsync.SyncReport, error) {
	eng, err := mdsync.NewEngine(mdsync.Config{
		Memory:  a.Engine,
		RootDir: rootDir,
		Repo:    space,
		Branch:  branch,
		DataDir: a.DataDir,
	})
	if err != nil {
		return nil, err
	}
	return eng.SyncAll(ctx)
}

// UnsealFile unseals [!LOCKED] stubs back onto disk for an operator, enforcing an optional Nektar Judge Policy Gate.
func (a *App) UnsealFile(ctx context.Context, targetPath, actor, space string) (int, *judgebridge.AdjudicateResponse, error) {
	if actor == "" {
		actor = "owner"
	}
	var gateResp *judgebridge.AdjudicateResponse
	if a.Judge != nil && a.Judge.PolicyGateEnabled() {
		var err error
		gateResp, err = a.Judge.CheckPolicyGate(ctx, "unseal", actor, space, targetPath)
		if err != nil {
			return 0, gateResp, err
		}
	}
	n, err := mdsync.UnsealFile(ctx, a.Engine, targetPath, memengine.OwnerPrincipal())
	if err != nil {
		return 0, gateResp, err
	}
	rcp := ""
	if gateResp != nil {
		rcp = gateResp.ReceiptToken
	}
	_ = a.Index.RecordAccess(ctx, memindex.AccessLogRecord{
		Client:  actor,
		Op:      "unseal",
		Shard:   space,
		Tool:    "unseal",
		Receipt: rcp,
	})
	return n, gateResp, nil
}

// SyncMarkdownFactsToJudge extracts structured YAML frontmatter, ```nektar-facts blocks, AND canonical
// iLang v5.0 blocks (::FACT, ::STATE, ::DECIDE, ::BOUNDARY, ::EXCLUDE, ::RULE, [VERB:...]) from a disk or
// Space Markdown file and pushes both typed facts/assertions and L0 boundaries/rules to the Robot Judge Law Book.
func (a *App) SyncMarkdownFactsToJudge(ctx context.Context, filePath, shardOverride string, anchor bool) (*judgebridge.SyncFactsResult, *judgebridge.ExtractedMarkdownFacts, error) {
	return a.SyncMarkdownFactsToJudgeExt(ctx, "", filePath, shardOverride, anchor)
}

// SyncMarkdownFactsToJudgeExt accepts an optional Working Brain space name so virtual Space files
// (such as "soul/soul.md" or "memory/policy.md") can be compiled and synced without a local disk checkout.
func (a *App) SyncMarkdownFactsToJudgeExt(ctx context.Context, space, filePath, shardOverride string, anchor bool) (*judgebridge.SyncFactsResult, *judgebridge.ExtractedMarkdownFacts, error) {
	if a.Judge == nil || !a.Judge.Configured() {
		return nil, nil, errors.New("service: nektar Robot Judge URL is not configured (set --judge-url or NEKTAR_JUDGE_URL)")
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
	// OwnerPubHex to the Robot Judge's POST /v1/lawbook/{shard}/sync-ilang endpoint so the Judge itself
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
	_, _ = a.RefreshVaultRuleMirrors(ctx)
	return summary, &extracted, nil
}

// ExportSpaceArchive exports a standard offline-verifiable .zip Open Memory Archive (nektar-archive/v2).
func (a *App) ExportSpaceArchive(ctx context.Context, space, branch, actor string, includePrivate bool) ([]byte, *memengine.CapsuleExportResult, error) {
	principal := memengine.ShareableCapsulePrincipal()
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
	res, _, zipBytes, err := a.Engine.ExportCapsuleAuthorized(ctx, space, branch, "", principal, !includePrivate)
	if err != nil {
		return nil, nil, err
	}
	return zipBytes, res, nil
}

// ExportFlatMarkdown exports a Space branch as a single readable Markdown document.
func (a *App) ExportFlatMarkdown(ctx context.Context, space, branch string) ([]byte, error) {
	_, capObj, _, err := a.Engine.ExportCapsuleAuthorized(ctx, space, branch, "", memengine.OwnerPrincipal(), false)
	if err != nil {
		return nil, err
	}
	return memrepo.WriteFlatMarkdown(capObj, a.Objects)
}

// VerifyResult unifies offline verification across .zip Open Memory Archives, nektarr1.* tokens, and .md files.
type VerifyResult struct {
	OK               bool                              `json:"ok"`
	Kind             string                            `json:"kind"` // archive | receipt | markdown
	Verdict          string                            `json:"verdict"`
	Reason           string                            `json:"reason,omitempty"`
	ArchiveReport    *archive.ArchiveVerifyReport      `json:"archiveReport,omitempty"`
	ReceiptVerify    *memengine.ReceiptVerification    `json:"receiptVerify,omitempty"`
	EmbeddedReceipts []judgebridge.EmbeddedReceiptRef  `json:"embeddedReceipts,omitempty"`
	TruthNote        string                            `json:"truthNote"`
}

// VerifyBytes verifies a .zip Open Memory Archive offline using nektar-core/archive.
func (a *App) VerifyArchiveBytes(ctx context.Context, zipBytes []byte) (*VerifyResult, error) {
	rep, err := archive.VerifySpaceArchive(ctx, zipBytes, archive.ArchiveVerifyOptions{
		OfflineStructural: true,
	})
	if err != nil {
		return &VerifyResult{
			OK:        false,
			Kind:      "archive",
			Verdict:   "red",
			Reason:    err.Error(),
			TruthNote: receipt.TruthNote,
		}, nil
	}
	verdict := "red"
	if rep.OK {
		verdict = "green"
	}
	return &VerifyResult{
		OK:            rep.OK,
		Kind:          "archive",
		Verdict:       verdict,
		ArchiveReport: rep,
		TruthNote:     receipt.TruthNote,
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
	// If local store does not hold this receipt (e.g. a Robot Judge verdict receipt), delegate to connected nektar Judge!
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
		return &VerifyResult{OK: false, Kind: "receipt", Verdict: "red", Reason: err.Error(), TruthNote: receipt.TruthNote}, nil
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
			Reason:    "no embedded nektarr1.* or nektarp1.* receipt tokens found in Markdown document",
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

// Ingest runs universal folder/file ingestion via internal/ingest.
func (a *App) Ingest(ctx context.Context, req ingest.Request) (*ingest.Result, error) {
	return ingest.NewService(a.Engine).Run(ctx, req)
}

// ImportSource imports a ChatGPT .zip, Claude .zip, Markdown, or text file into a Space.
func (a *App) ImportSource(ctx context.Context, sourcePath, space string, dryRun bool) (*importer.ImportReport, error) {
	raw, err := os.ReadFile(sourcePath)
	if err != nil {
		return nil, err
	}
	ext := strings.ToLower(filepath.Ext(sourcePath))
	if ext == ".zip" {
		zr, zErr := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if zErr != nil {
			return nil, fmt.Errorf("import: open zip: %w", zErr)
		}
		format, sErr := importer.SniffZIPFormat(zr)
		if sErr != nil {
			return nil, sErr
		}
		var (
			cands   []importer.CandidateNote
			sources []string
		)
		switch format {
		case importer.FormatChatGPTZIP:
			cands, sources, err = importer.ParseChatGPTZIP(zr)
		case importer.FormatClaudeZIP:
			cands, sources, err = importer.ParseClaudeZIP(zr, true)
		case importer.FormatDeepSeekZIP:
			cands, sources, err = importer.ParseDeepSeekZIP(zr)
		default:
			return nil, fmt.Errorf("import: unsupported zip format %q", format)
		}
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(space) != "" {
			for i := range cands {
				cands[i].Space = strings.TrimSpace(space)
			}
		}
		return importer.CommitCandidates(ctx, a.Engine, format, cands, sources, dryRun)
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
	return importer.CommitCandidates(ctx, a.Engine, importer.FormatText, cands, []string{sourcePath}, dryRun)
}

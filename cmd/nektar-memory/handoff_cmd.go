package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/hooks"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

const (
	handoffDispatchShard = "__access__"
	handoffDispatchClass = "handoff-dispatch"
)

type handoffDispatchRecord struct {
	HandoffID  string `json:"handoffId"`
	Space      string `json:"space"`
	SessionID  string `json:"sessionId,omitempty"`
	FromAgent  string `json:"fromAgent,omitempty"`
	ToAgent    string `json:"toAgent,omitempty"`
	Branch     string `json:"branch,omitempty"`
	BaseHead   string `json:"baseHead,omitempty"`
	Status     string `json:"status"` // "in_transit" | "accepted"
	RecordedAt string `json:"recordedAt"`
	AcceptedBy string `json:"acceptedBy,omitempty"`
	AcceptedAt string `json:"acceptedAt,omitempty"`
}

type handoffPacketResult struct {
	OK               bool     `json:"ok"`
	HandoffID        string   `json:"handoffId,omitempty"`
	Status           string   `json:"status,omitempty"`
	FromAgent        string   `json:"fromAgent,omitempty"`
	ToAgent          string   `json:"toAgent,omitempty"`
	BaseHead         string   `json:"baseHead,omitempty"`
	RecordedAt       string   `json:"recordedAt,omitempty"`
	AcceptedBy       string   `json:"acceptedBy,omitempty"`
	AcceptedAt       string   `json:"acceptedAt,omitempty"`
	Space            string   `json:"space"`
	Branch           string   `json:"branch,omitempty"`
	SessionID        string   `json:"sessionId,omitempty"`
	Client           string   `json:"client,omitempty"`
	Goal             string   `json:"goal,omitempty"`
	VerifyStatus     string   `json:"verifyStatus"`
	FilesModified    []string `json:"filesModified,omitempty"`
	VerifiedChecks   []string `json:"verifiedChecks,omitempty"`
	DeadEnds         []string `json:"deadEnds,omitempty"`
	UncommittedFiles []string `json:"uncommittedFiles,omitempty"`
	RepoNotes        []string `json:"repoNotes,omitempty"`
	NextAction       string   `json:"nextAction"`
	SecretsScrubbed  int      `json:"secretsScrubbed"`
	Copied           bool     `json:"copied,omitempty"`
	WrittenFile      string   `json:"writtenFile,omitempty"`
	Markdown         string   `json:"markdown"`
}

func newHandoffID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err == nil {
		return "hf-" + hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("hf-%d", time.Now().UnixNano())
}

func normalizeAgentSlug(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

func appendHandoffDispatchFrag(ctx context.Context, app *service.App, rec handoffDispatchRecord) error {
	if app == nil || app.DB == nil || rec.HandoffID == "" {
		return fmt.Errorf("handoff database unavailable")
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	now, pub := time.Now().Unix(), ""
	prov := core.Provenance{Source: "cli:handoff", Time: now}
	if app.Port != nil {
		pub, _ = app.Port.SigningPubKeyHex(ctx)
		prov.SignerPub = strings.ToLower(strings.TrimSpace(pub))
		sig, sErr := app.Port.SignDigest(ctx, core.ProvenanceDigest(raw, prov))
		if sErr != nil {
			return fmt.Errorf("sign handoff dispatch: %w", sErr)
		}
		prov.Signature = sig
	}
	provBytes, pErr := core.SerializeProvenanceChecked(prov)
	if pErr != nil {
		return pErr
	}
	hdp := core.ComputeHDPV2(raw, prov)
	leaf := core.ComputeLeaf(core.Fragment{Data: raw, Provenance: prov, HDP: hdp, RecordClass: core.RecordClassFragment, Level: memengine.DefaultPrivateNoteLevel})
	_, _, err = app.DB.AppendFragment(store.FragmentRecord{Shard: handoffDispatchShard, HDP: core.ToHex(hdp), Leaf: core.ToHex(leaf), Data: raw, Provenance: provBytes, Level: memengine.DefaultPrivateNoteLevel, Class: handoffDispatchClass, RecordClass: core.RecordClassFragment, CreatedAt: now, BatchN: -1, LeafIndex: -1})
	return err
}

func loadHandoffDispatchByID(app *service.App, handoffID string) (handoffDispatchRecord, bool, error) {
	frags, err := app.DB.ListFragments(handoffDispatchShard)
	if err != nil {
		return handoffDispatchRecord{}, false, err
	}
	var latest handoffDispatchRecord
	found := false
	for _, f := range frags {
		if f.Forgotten || f.Class != handoffDispatchClass || len(f.Data) == 0 {
			continue
		}
		var rec handoffDispatchRecord
		if json.Unmarshal(f.Data, &rec) == nil && strings.EqualFold(rec.HandoffID, handoffID) {
			latest, found = rec, true
		}
	}
	return latest, found, nil
}

func recordHandoffDispatch(ctx context.Context, app *service.App, pkt *handoffPacketResult) {
	if app != nil && app.DB != nil && pkt != nil && pkt.HandoffID != "" {
		_ = appendHandoffDispatchFrag(ctx, app, handoffDispatchRecord{
			HandoffID: pkt.HandoffID, Space: pkt.Space, SessionID: pkt.SessionID,
			FromAgent: pkt.FromAgent, ToAgent: pkt.ToAgent, Branch: pkt.Branch,
			BaseHead: pkt.BaseHead, Status: pkt.Status, RecordedAt: pkt.RecordedAt,
		})
	}
}

var handoffDispatchMu sync.Mutex

func acceptHandoffDispatch(ctx context.Context, app *service.App, handoffID, asAgent, cwd string, allowMovedHead bool) (*handoffDispatchRecord, error) {
	handoffDispatchMu.Lock()
	defer handoffDispatchMu.Unlock()
	id := strings.ToLower(strings.TrimSpace(handoffID))
	agent := normalizeAgentSlug(asAgent)
	if id == "" {
		return nil, fmt.Errorf("handoff -accept requires a handoffId")
	}
	if agent == "" {
		return nil, fmt.Errorf("handoff -accept requires -as <agent> (e.g. codex, cursor, claude)")
	}
	if app == nil || app.DB == nil {
		return nil, fmt.Errorf("handoff database unavailable")
	}
	rec, found, err := loadHandoffDispatchByID(app, id)
	if err != nil {
		return nil, fmt.Errorf("read handoff ledger: %w", err)
	}
	if !found {
		return nil, fmt.Errorf("REFUSED-UNKNOWN-HANDOFF: handoff %q was not found in this node's ledger", id)
	}
	if rec.Status == "accepted" {
		return &rec, fmt.Errorf("REFUSED-DUPLICATE-HANDOFF: handoff %s was already accepted by %s at %s", rec.HandoffID, rec.AcceptedBy, rec.AcceptedAt)
	}
	if rec.ToAgent != "" && !strings.EqualFold(rec.ToAgent, agent) {
		return &rec, fmt.Errorf("REFUSED-WRONG-RECIPIENT: handoff %s was addressed to %s, not %s", rec.HandoffID, rec.ToAgent, agent)
	}
	if !allowMovedHead && rec.BaseHead != "" {
		_, curHead, _ := inspectGitWorkingTreeForHandoff(ctx, cwd)
		if curHead != "" && !strings.EqualFold(curHead, rec.BaseHead) {
			return &rec, fmt.Errorf("REFUSED-STALE-HEAD: handoff %s was created at commit %s, but current HEAD is %s (re-run nektar handoff or pass -allow-moved-head)", rec.HandoffID, rec.BaseHead, curHead)
		}
	}
	rec.Status = "accepted"
	rec.AcceptedBy = agent
	rec.AcceptedAt = time.Now().UTC().Format(time.RFC3339)
	if err := appendHandoffDispatchFrag(ctx, app, rec); err != nil {
		return nil, fmt.Errorf("persist handoff acceptance: %w", err)
	}
	return &rec, nil
}

func cmdHandoff(args []string) error {
	var g globalFlags
	var space, sessionID, nextAction, outFile, cwdOverride, toAgent, acceptID, asAgent string
	var limit int
	var copyMD, asJSON, allowMovedHead bool

	fs := flag.NewFlagSet("handoff", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `Usage: nektar handoff [flags] [optional next-step instruction]

Build a compact, secret-scrubbed Agent Handoff Packet (~250 tokens) from the current
repository's active session, verified checks, quarantined dead-ends, and standing memory
so you can switch mid-task between Claude Code, Codex, Cursor, or a fresh context window.

Flags:
`)
		fs.PrintDefaults()
	}
	bindGlobalFlags(fs, &g)
	fs.StringVar(&space, "space", "", "Source Space (auto-detected from current repo or linked Git worktree)")
	fs.StringVar(&sessionID, "session", "", "Specific coding-session ID (defaults to latest session in Space)")
	fs.StringVar(&toAgent, "to", "", "Optional intended recipient agent (e.g. codex, cursor, hermes)")
	fs.StringVar(&acceptID, "accept", "", "Accept an existing in_transit handoffId instead of creating a new packet")
	fs.StringVar(&asAgent, "as", "", "Accepting agent identity (required with -accept)")
	fs.BoolVar(&allowMovedHead, "allow-moved-head", false, "Allow -accept even if git HEAD moved since handoff creation")
	fs.StringVar(&nextAction, "next", "", "Explicit next-step instruction for the incoming agent")
	fs.StringVar(&outFile, "out", "", "Write Markdown handoff packet to file (e.g. HANDOFF.md)")
	fs.StringVar(&cwdOverride, "cwd", "", "Working directory override")
	fs.IntVar(&limit, "limit", 5, "Max recalled repo notes and standing directives to include")
	fs.BoolVar(&copyMD, "copy", false, "Copy the Markdown handoff packet directly to the OS clipboard")
	fs.BoolVar(&asJSON, "json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(nextAction) == "" && fs.NArg() > 0 {
		nextAction = strings.TrimSpace(strings.Join(fs.Args(), " "))
	}
	if limit <= 0 {
		limit = 5
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	cwd := strings.TrimSpace(cwdOverride)
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	if strings.TrimSpace(acceptID) != "" {
		rec, aErr := acceptHandoffDispatch(ctx, app, acceptID, asAgent, cwd, allowMovedHead)
		if aErr != nil {
			return aErr
		}
		if asJSON {
			return printJSON(rec)
		}
		fmt.Printf("Accepted handoff %s as %s (from %s, base %s). No duplicate pickup is allowed. Continue from the packet's Next Action.\n",
			rec.HandoffID, rec.AcceptedBy, rec.FromAgent, rec.BaseHead)
		return nil
	}
	pkt := buildHandoffPacket(ctx, app, handoffBuildOpts{
		cwd:        cwd,
		space:      space,
		sessionID:  sessionID,
		toAgent:    toAgent,
		nextAction: nextAction,
		noteLimit:  limit,
	})
	recordHandoffDispatch(ctx, app, pkt)

	if strings.TrimSpace(outFile) != "" {
		cleanOut := filepath.Clean(strings.TrimSpace(outFile))
		if err := os.WriteFile(cleanOut, []byte(pkt.Markdown), 0o600); err != nil {
			return err
		}
		pkt.WrittenFile = cleanOut
	}
	if copyMD && copyToClipboard(pkt.Markdown) == nil {
		pkt.Copied = true
	}

	if asJSON {
		return printJSON(pkt)
	}
	fmt.Print(pkt.Markdown)
	if pkt.Copied {
		fmt.Fprintln(os.Stderr, "✓ Copied Nektar handoff packet to clipboard.")
	}
	if pkt.WrittenFile != "" {
		fmt.Fprintf(os.Stderr, "✓ Wrote Nektar handoff packet to %s\n", pkt.WrittenFile)
	}
	return nil
}

func resolveHandoffSpace(app *service.App, cwd, explicitSpace string) string {
	if sp := strings.TrimSpace(explicitSpace); sp != "" {
		return sp
	}
	if app != nil && app.Engine != nil && strings.TrimSpace(cwd) != "" {
		if sp := app.Engine.ResolveWorkspaceMemoryForCWD(cwd); sp != "" && sp != "default" {
			return sp
		}
	}
	if root := memengine.FindProjectRoot(cwd); root != "" {
		if slug := memengine.ProjectSlug(root); slug != "" {
			return memengine.ProjectSpacePrefix + slug
		}
	}
	return memengine.PersonalSpace
}

func scrubHandoffLine(raw string, scrubbedCount *int) string {
	t := strings.TrimSpace(raw)
	if t == "" {
		return ""
	}
	sr := guard.Scrub(t)
	switch {
	case sr.Verdict == guard.ScrubBlocked || len(sr.BlockedRules) > 0:
		if scrubbedCount != nil {
			*scrubbedCount++
		}
		if sr.SanitizedText != "" && sr.SanitizedText != t {
			return strings.TrimSpace(sr.SanitizedText)
		}
		return "[REDACTED-SECRET]"
	case sr.Verdict == guard.ScrubRedacted && sr.SanitizedText != "":
		if scrubbedCount != nil {
			*scrubbedCount++
		}
		return strings.TrimSpace(sr.SanitizedText)
	default:
		return t
	}
}

func inspectGitWorkingTreeForHandoff(ctx context.Context, cwd string) (branch, head string, dirty []string) {
	if strings.TrimSpace(cwd) == "" {
		return "", "", nil
	}
	gitCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	bCmd := exec.CommandContext(gitCtx, "git", "-C", cwd, "rev-parse", "--abbrev-ref", "HEAD") //nolint:gosec // read-only local git status
	if out, err := bCmd.Output(); err == nil {
		branch = strings.TrimSpace(string(out))
	}
	hCmd := exec.CommandContext(gitCtx, "git", "-C", cwd, "rev-parse", "--short", "HEAD") //nolint:gosec // read-only local git HEAD
	if out, err := hCmd.Output(); err == nil {
		head = strings.TrimSpace(string(out))
	}
	sCmd := exec.CommandContext(gitCtx, "git", "-C", cwd, "status", "--porcelain") //nolint:gosec // read-only local git status
	if out, err := sCmd.Output(); err == nil {
		for ln := range strings.SplitSeq(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
			t := strings.TrimSpace(ln)
			if t == "" {
				continue
			}
			dirty = append(dirty, t)
			if len(dirty) >= 12 {
				break
			}
		}
	}
	return branch, head, dirty
}

func selectHandoffSessions(
	ctx context.Context,
	app *service.App,
	space, explicitSpace, explicitSessionID string,
) (resolvedSpace string, active *memindex.SessionCapsule, recent []memindex.SessionCapsule) {
	resolvedSpace = space
	if app == nil || app.Index == nil {
		return resolvedSpace, nil, nil
	}
	recent, _ = app.Index.SearchSessions(ctx, "", space, 12)
	if sid := strings.TrimSpace(explicitSessionID); sid != "" {
		c, err := app.Index.GetSessionCapsule(ctx, sid)
		if err == nil && c != nil {
			if strings.TrimSpace(explicitSpace) == "" && c.Space != "" {
				resolvedSpace = c.Space
			}
			return resolvedSpace, c, recent
		}
		return resolvedSpace, nil, recent
	}
	if len(recent) > 0 {
		c := recent[0]
		return resolvedSpace, &c, recent
	}
	return resolvedSpace, nil, nil
}

func collectHandoffDeadEnds(active *memindex.SessionCapsule, recent []memindex.SessionCapsule, scrubbed *int) []string {
	var out []string
	appendUnique := func(items []string) {
		for _, d := range items {
			clean := scrubHandoffLine(d, scrubbed)
			if clean != "" && !slices.Contains(out, clean) && len(out) < 6 {
				out = append(out, clean)
			}
		}
	}
	if active != nil {
		appendUnique(active.DiscardedAttempts)
	}
	for _, c := range recent {
		if active != nil && c.SessionID == active.SessionID {
			continue
		}
		if c.PromotedSeq > 0 && !c.IsDiscarded() {
			continue
		}
		appendUnique(c.DiscardedAttempts)
	}
	return out
}

func populateActiveSessionHandoff(pkt *handoffPacketResult, cap *memindex.SessionCapsule, scrubbed *int) {
	pkt.VerifyStatus = "no code edits recorded in active session"
	if cap == nil {
		return
	}
	pkt.SessionID = cap.SessionID
	pkt.Client = cap.Client
	pkt.Goal = scrubHandoffLine(cap.PromptGoal, scrubbed)
	if pkt.Goal == "" {
		pkt.Goal = scrubHandoffLine(cap.OutcomeSummary, scrubbed)
	}
	if pkt.Branch == "" && cap.Branch != "" {
		pkt.Branch = cap.Branch
	}
	srcFiles := cap.FilesModified
	if len(srcFiles) == 0 {
		srcFiles = cap.FilesTouched
	}
	pkt.FilesModified = scrubUniqueBounded(srcFiles, 10, scrubbed)
	pkt.VerifiedChecks = scrubUniqueBounded(cap.VerificationRuns, 6, scrubbed)

	switch {
	case cap.LastEditStep > 0 && cap.LastVerifyPassStep >= cap.LastEditStep:
		pkt.VerifyStatus = fmt.Sprintf("[VERIFIED] post-edit checks passed (verify step %d >= edit step %d)", cap.LastVerifyPassStep, cap.LastEditStep)
	case cap.LastEditStep > 0:
		pkt.VerifyStatus = fmt.Sprintf("UNVERIFIED edits pending test/build check (edit step %d > last verify step %d)", cap.LastEditStep, cap.LastVerifyPassStep)
	case len(pkt.VerifiedChecks) > 0:
		pkt.VerifyStatus = "[VERIFIED] checks passed"
	}
}

func scrubUniqueBounded(items []string, max int, scrubbed *int) []string {
	var out []string
	for _, it := range items {
		c := scrubHandoffLine(it, scrubbed)
		if c != "" && !slices.Contains(out, c) && len(out) < max {
			out = append(out, c)
		}
	}
	return out
}

func collectHandoffRepoNotes(
	ctx context.Context,
	app *service.App,
	space, goal string,
	noteLimit int,
	scrubbed *int,
) []string {
	if app == nil || noteLimit <= 0 {
		return nil
	}
	seenSeq := make(map[string]bool)
	var out []string

	queries := []struct {
		target string
		q      string
	}{
		{target: space, q: goal},
		{target: space, q: ""},
	}
	if space != memengine.PersonalSpace {
		queries = append(queries, struct {
			target string
			q      string
		}{target: memengine.PersonalSpace, q: ""})
	}

	for _, pq := range queries {
		if len(out) >= noteLimit {
			break
		}
		items, err := app.Recall(ctx, service.RecallOptions{
			ClientID:             "cli-handoff",
			Space:                pq.target,
			Query:                pq.q,
			Limit:                noteLimit,
			AllowUnanchoredDraft: true,
			IncludeGraph:         true,
			OwnerView:            true,
		})
		if err != nil {
			continue
		}
		for _, it := range items {
			line, ok := formatRecalledHandoffNote(it, seenSeq, scrubbed)
			if !ok {
				continue
			}
			out = append(out, line)
			if len(out) >= noteLimit {
				break
			}
		}
	}
	return out
}

func formatRecalledHandoffNote(it memengine.RecalledFragment, seenSeq map[string]bool, scrubbed *int) (string, bool) {
	if it.Level >= 80 || strings.TrimSpace(it.Text) == "" {
		return "", false
	}
	key := fmt.Sprintf("%s#%d", it.Shard, it.Seq)
	if seenSeq[key] {
		return "", false
	}
	seenSeq[key] = true
	badge, compact := hooks.CompactNotePreviewAndBadge(hooks.PrefetchNote{
		Space: it.Shard,
		Seq:   it.Seq,
		Class: it.Class,
		Text:  it.Text,
	})
	compact = scrubHandoffLine(compact, scrubbed)
	if compact == "" {
		return "", false
	}
	if len(compact) > 180 {
		compact = compact[:177] + "..."
	}
	if pathHint := strings.TrimSpace(it.Path); pathHint != "" {
		return fmt.Sprintf("%s (`%s`) %s", badge, pathHint, compact), true
	}
	return fmt.Sprintf("%s %s", badge, compact), true
}

type handoffBuildOpts struct {
	cwd        string
	space      string
	sessionID  string
	toAgent    string
	nextAction string
	noteLimit  int
}

func buildHandoffPacket(ctx context.Context, app *service.App, opts handoffBuildOpts) *handoffPacketResult {
	initialSpace := resolveHandoffSpace(app, opts.cwd, opts.space)
	gitBranch, gitHead, dirtyFiles := inspectGitWorkingTreeForHandoff(ctx, opts.cwd)
	space, activeCap, recentCaps := selectHandoffSessions(ctx, app, initialSpace, opts.space, opts.sessionID)

	scrubbed := 0
	pkt := &handoffPacketResult{
		OK:               true,
		HandoffID:        newHandoffID(),
		Status:           "in_transit",
		ToAgent:          normalizeAgentSlug(opts.toAgent),
		BaseHead:         gitHead,
		RecordedAt:       time.Now().UTC().Format(time.RFC3339),
		Space:            space,
		Branch:           gitBranch,
		UncommittedFiles: scrubUniqueBounded(dirtyFiles, 12, &scrubbed),
	}
	populateActiveSessionHandoff(pkt, activeCap, &scrubbed)
	pkt.FromAgent = normalizeAgentSlug(pkt.Client)
	pkt.DeadEnds = collectHandoffDeadEnds(activeCap, recentCaps, &scrubbed)
	pkt.RepoNotes = collectHandoffRepoNotes(ctx, app, space, pkt.Goal, opts.noteLimit, &scrubbed)

	next := scrubHandoffLine(opts.nextAction, &scrubbed)
	if next == "" {
		if strings.HasPrefix(pkt.VerifyStatus, "UNVERIFIED") {
			next = "Run test/build verification on the modified files, resolve any failures, and complete the active goal."
		} else {
			next = "Continue from the verified repository state above; run verification before completion."
		}
	}
	pkt.NextAction = next
	pkt.SecretsScrubbed = scrubbed
	pkt.Markdown = renderHandoffMarkdown(pkt)
	return pkt
}

func renderHandoffMarkdown(pkt *handoffPacketResult) string {
	var b strings.Builder
	headerBranch := ""
	if pkt.Branch != "" {
		headerBranch = " · branch `" + pkt.Branch + "`"
	}
	fmt.Fprintf(&b, "# Nektar Agent Handoff (`%s`%s)\n", pkt.Space, headerBranch)
	b.WriteString("> Secret-scrubbed context packet. Reuse `[VERIFIED]` facts; do NOT repeat quarantined dead-ends.\n")
	if pkt.HandoffID != "" {
		toLabel := pkt.ToAgent
		if toLabel == "" {
			toLabel = "any-agent"
		}
		fromLabel := pkt.FromAgent
		if fromLabel == "" {
			fromLabel = "agent"
		}
		headPart := ""
		if pkt.BaseHead != "" {
			headPart = " · base `" + pkt.BaseHead + "`"
		}
		fmt.Fprintf(&b, "> Handoff `%s` · from `%s` -> `%s`%s · status `%s` · accept: `nektar handoff -accept %s -as <agent>`\n",
			pkt.HandoffID, fromLabel, toLabel, headPart, pkt.Status, pkt.HandoffID)
	}
	b.WriteByte('\n')

	if pkt.SessionID != "" {
		shortID := pkt.SessionID
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		lbl := pkt.Client
		if lbl == "" {
			lbl = "agent"
		}
		fmt.Fprintf(&b, "## Active Task (`%s` · `%s`)\n", lbl, shortID)
	} else {
		b.WriteString("## Active Task\n")
	}
	if pkt.Goal != "" {
		fmt.Fprintf(&b, "- **Goal:** %s\n", pkt.Goal)
	}
	if len(pkt.FilesModified) > 0 {
		fmt.Fprintf(&b, "- **Files Touched:** `%s`\n", strings.Join(pkt.FilesModified, "`, `"))
	}
	if len(pkt.VerifiedChecks) > 0 {
		fmt.Fprintf(&b, "- **Passing Checks:** `%s`\n", strings.Join(pkt.VerifiedChecks, "`, `"))
	}
	fmt.Fprintf(&b, "- **Verification State:** %s\n", pkt.VerifyStatus)

	if len(pkt.UncommittedFiles) > 0 {
		b.WriteString("\n## Working Tree (`git status -s`)\n")
		for _, df := range pkt.UncommittedFiles {
			fmt.Fprintf(&b, "- `%s`\n", df)
		}
	}
	if len(pkt.DeadEnds) > 0 {
		b.WriteString("\n## Quarantined Dead-Ends (Failed Previously — Do Not Repeat)\n")
		for _, de := range pkt.DeadEnds {
			fmt.Fprintf(&b, "- %s\n", de)
		}
	}
	if len(pkt.RepoNotes) > 0 {
		b.WriteString("\n## Repo Memory & Standing Directives\n")
		for _, rn := range pkt.RepoNotes {
			fmt.Fprintf(&b, "- %s\n", rn)
		}
	}
	b.WriteString("\n## Next Action\n")
	b.WriteString(pkt.NextAction + "\n")
	return b.String()
}

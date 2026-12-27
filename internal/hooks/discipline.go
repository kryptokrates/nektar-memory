package hooks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/speakeasy-api/agenthooks"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/epistemic"
	memory "github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/sysutil"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

// DisciplineConfig controls deterministic zero-token workflow gates (`requireVerify`, `tdd`, `freezePaths`).
type DisciplineConfig = sysutil.DisciplineConfig

// SessionStateBackend is an optional Backend extension implemented by both InProcessBackend
// and DaemonHTTPBackend to inspect live SessionCapsule state and Layer-2 dead-end history.
type SessionStateBackend interface {
	GetSessionCapsule(ctx context.Context, sessionID string) (*memindex.SessionCapsule, error)
	SearchDeadEndSessions(ctx context.Context, space, query string, limit int) ([]memindex.SessionCapsule, error)
}

func resolveDisciplineEndpoint() (baseURL, token string) {
	if explicit := strings.TrimSpace(os.Getenv("NEKTAR_SERVER_URL")); explicit != "" {
		baseURL = strings.TrimRight(explicit, "/")
		token = strings.TrimSpace(os.Getenv("NEKTAR_HTTP_TOKEN"))
		return baseURL, token
	}
	if os.Getenv("NEKTAR_ISOLATED_DAEMON") == "1" || os.Getenv("NEKTAR_NO_JUDGE_AUTODISCOVER") == "1" {
		return "", ""
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", ""
	}
	raw, err := os.ReadFile(filepath.Join(home, ".nektar", "active-daemon.json")) //nolint:gosec // standard loopback daemon descriptor
	if err != nil {
		return "", ""
	}
	var desc struct {
		URL     string `json:"url"`
		Network string `json:"network"`
	}
	if json.Unmarshal(raw, &desc) != nil || desc.URL == "" {
		return "", ""
	}
	sub := "main"
	if strings.EqualFold(desc.Network, "testnet") {
		sub = "test"
	}
	if tok, rErr := os.ReadFile(filepath.Join(home, ".nektar", sub, "http-token")); rErr == nil { //nolint:gosec // standard loopback token
		token = strings.TrimSpace(string(tok))
	}
	return strings.TrimRight(desc.URL, "/"), token
}

func fetchDaemonDisciplineConfig() DisciplineConfig {
	var cfg DisciplineConfig
	baseURL, token := resolveDisciplineEndpoint()
	if baseURL == "" {
		return cfg
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return cfg
	}
	host := strings.ToLower(u.Hostname())
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return cfg
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v1/glass-wall/discipline", nil)
	if err != nil {
		return cfg
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	hc := &http.Client{Timeout: 200 * time.Millisecond}
	resp, err := hc.Do(req) //nolint:gosec // loopback-verified URL above
	if err != nil || resp == nil {
		return cfg
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return cfg
	}
	var payload struct {
		OK         bool             `json:"ok"`
		Discipline DisciplineConfig `json:"discipline"`
	}
	if json.NewDecoder(resp.Body).Decode(&payload) == nil && payload.OK {
		return payload.Discipline
	}
	return cfg
}

// LoadDisciplineConfig reads live discipline policy from the Rules daemon's signed `__policies__`
// fragment (`GET /v1/glass-wall/discipline`) and applies `NEKTAR_REQUIRE_VERIFY`, `NEKTAR_TDD_MODE`,
// and `NEKTAR_FREEZE_PATHS` overrides (zero local discipline.json sidecar).
func LoadDisciplineConfig() DisciplineConfig {
	cfg := fetchDaemonDisciplineConfig()
	if v, ok := parseEnvBool("NEKTAR_REQUIRE_VERIFY"); ok {
		cfg.RequireVerify = v
	}
	if v, ok := parseEnvBool("NEKTAR_TDD_MODE"); ok {
		cfg.TDD = v
	}
	if rawFreeze, exists := os.LookupEnv("NEKTAR_FREEZE_PATHS"); exists {
		cfg.FreezePaths = ParseFreezePathsSpec(rawFreeze)
	}
	return cfg
}

// ParseFreezePathsSpec normalizes comma-separated relative directory/file/glob scopes for `--freeze`.
func ParseFreezePathsSpec(raw string) []string {
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		p := strings.TrimSpace(strings.ReplaceAll(part, "\\", "/"))
		p = strings.TrimPrefix(p, "./")
		p = strings.Trim(p, "/")
		if p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func parseEnvBool(key string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	default:
		return false, false
	}
}

// GetSessionCapsule fetches sessionID directly from SQLite in-process.
func (b *InProcessBackend) GetSessionCapsule(ctx context.Context, sessionID string) (*memindex.SessionCapsule, error) {
	if b == nil || b.Index == nil || strings.TrimSpace(sessionID) == "" {
		return nil, nil
	}
	return b.Index.GetSessionCapsule(ctx, sessionID)
}

// SearchDeadEndSessions searches recent coding sessions in space matching query in-process.
func (b *InProcessBackend) SearchDeadEndSessions(ctx context.Context, space, query string, limit int) ([]memindex.SessionCapsule, error) {
	if b == nil || b.Index == nil || strings.TrimSpace(space) == "" || strings.TrimSpace(query) == "" {
		return nil, nil
	}
	return b.Index.SearchSessions(ctx, query, space, limit)
}

// GetSessionCapsule fetches sessionID over loopback HTTP (`GET /v1/sessions/{id}`).
func (d *DaemonHTTPBackend) GetSessionCapsule(ctx context.Context, sessionID string) (*memindex.SessionCapsule, error) {
	sid := strings.TrimSpace(sessionID)
	if d == nil || d.BaseURL == "" || sid == "" {
		return nil, nil
	}
	raw, code, err := d.doJSON(ctx, "", http.MethodGet, "/v1/sessions/"+url.PathEscape(sid), true, nil)
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var resp struct {
		Session *memindex.SessionCapsule `json:"session"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	return resp.Session, nil
}

// SearchDeadEndSessions queries `GET /v1/sessions?space=...&q=...` over loopback HTTP.
func (d *DaemonHTTPBackend) SearchDeadEndSessions(ctx context.Context, space, query string, limit int) ([]memindex.SessionCapsule, error) {
	sp := strings.TrimSpace(space)
	q := strings.TrimSpace(query)
	if d == nil || d.BaseURL == "" || sp == "" || q == "" {
		return nil, nil
	}
	if limit <= 0 {
		limit = 4
	}
	path := fmt.Sprintf("/v1/sessions?space=%s&q=%s&limit=%d", url.QueryEscape(sp), url.QueryEscape(q), limit)
	raw, code, err := d.doJSON(ctx, "", http.MethodGet, path, true, nil)
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var resp struct {
		Sessions []memindex.SessionCapsule `json:"sessions"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	return resp.Sessions, nil
}

var productionCodeExts = map[string]bool{
	".go": true, ".ts": true, ".tsx": true, ".js": true, ".jsx": true, ".mjs": true, ".cjs": true,
	".py": true, ".rs": true, ".java": true, ".kt": true, ".rb": true, ".cs": true,
	".c": true, ".cpp": true, ".cc": true, ".h": true, ".hpp": true, ".swift": true, ".php": true,
}

var nonVerifiableProseExts = map[string]bool{
	".md": true, ".mdx": true, ".txt": true, ".rst": true, ".adoc": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true, ".webp": true, ".pdf": true,
}

func isTestFilePath(p string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"))
	if norm == "" {
		return false
	}
	base := norm
	if idx := strings.LastIndexByte(norm, '/'); idx >= 0 {
		base = norm[idx+1:]
	}
	if strings.HasSuffix(base, "_test.go") ||
		strings.Contains(base, ".test.") ||
		strings.Contains(base, ".spec.") ||
		strings.HasPrefix(base, "test_") ||
		strings.HasSuffix(base, "_test.py") ||
		strings.HasSuffix(base, "test.java") ||
		strings.HasSuffix(base, "tests.cs") ||
		strings.HasSuffix(base, "_test.rs") {
		return true
	}
	for _, seg := range []string{"/test/", "/tests/", "/__tests__/", "/spec/", "/e2e/"} {
		if strings.Contains("/"+norm, seg) {
			return true
		}
	}
	return false
}

func isProductionSourcePath(p string) bool {
	if isTestFilePath(p) {
		return false
	}
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(p)))
	return productionCodeExts[ext]
}

func filterVerifiableCodeFiles(paths []string) []string {
	var out []string
	for _, raw := range paths {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		base := strings.ToLower(filepath.Base(p))
		if base == "license" || base == ".gitignore" || base == ".gitattributes" {
			continue
		}
		ext := strings.ToLower(filepath.Ext(base))
		if nonVerifiableProseExts[ext] {
			continue
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func extractWriteTargetPaths(toolInput []byte) []string {
	if len(toolInput) == 0 {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(toolInput, &m) != nil {
		return extractPatchTargetPaths(string(toolInput))
	}
	var out []string
	for _, k := range []string{"file_path", "path", "target_file", "filePath", "notebook_path"} {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	for _, pk := range []string{"patch", "input", "diff", "changes"} {
		if s, ok := m[pk].(string); ok && s != "" {
			out = append(out, extractPatchTargetPaths(s)...)
		}
	}
	return out
}

func extractPatchTargetPaths(patchText string) []string {
	return sysutil.ExtractPatchTargetPaths(patchText)
}

func isFileMutatingTool(tc agenthooks.ToolCall) bool {
	switch strings.ToLower(strings.TrimSpace(string(tc.Canonical))) {
	case "write", "edit", "file_write", "file_edit", "patch", "notebook_edit":
		return true
	}
	switch strings.ToLower(strings.TrimSpace(tc.Name)) {
	case "write", "edit", "multiedit", "notebookedit", "apply_patch", "write_file", "edit_file", "replace_file_content":
		return true
	default:
		return false
	}
}

// CheckFreezePreTool enforces deterministic `gstack`-style `--freeze <paths>` edit-scope locking:
// when FreezePaths is non-empty, file-mutating tool calls targeting any path outside the allowed
// directory/file/glob scopes are denied in <1 ms outside the LLM.
func CheckFreezePreTool(cwd string, tc agenthooks.ToolCall) (blocked bool, reason string) {
	scopes := LoadDisciplineConfig().FreezePaths
	if len(scopes) == 0 || !isFileMutatingTool(tc) {
		return false, ""
	}
	targets := extractWriteTargetPaths(tc.Input)
	if len(targets) == 0 {
		return false, ""
	}
	baseRoot := strings.TrimSpace(cwd)
	if projRoot := memory.FindProjectRoot(baseRoot); projRoot != "" {
		baseRoot = projRoot
	}
	for _, rawTarget := range targets {
		relNorm := normalizeTargetRelToRoot(baseRoot, cwd, rawTarget)
		if !matchesAnyFreezeScope(relNorm, scopes) {
			return true, fmt.Sprintf(
				"Nektar Edit-Scope Freeze (--freeze): Editing %q is outside frozen scope [%s]. Keep edits inside the allowed scope or ask the user to run 'nektar protect --unfreeze'.",
				relNorm, strings.Join(scopes, ", "),
			)
		}
	}
	return false, ""
}

func normalizeTargetRelToRoot(projRoot, cwd, target string) string {
	clean := strings.TrimSpace(target)
	if clean == "" {
		return ""
	}
	absTarget := clean
	if !filepath.IsAbs(absTarget) {
		anchor := strings.TrimSpace(cwd)
		if anchor == "" {
			anchor = projRoot
		}
		if anchor != "" {
			absTarget = filepath.Join(anchor, clean)
		}
	}
	absTarget = filepath.Clean(absTarget)
	if projRoot != "" {
		if rel, err := filepath.Rel(filepath.Clean(projRoot), absTarget); err == nil {
			slashed := strings.ReplaceAll(rel, "\\", "/")
			if slashed != ".." && !strings.HasPrefix(slashed, "../") {
				return strings.TrimPrefix(slashed, "./")
			}
			return slashed
		}
	}
	return strings.TrimPrefix(strings.ReplaceAll(clean, "\\", "/"), "./")
}

func matchesAnyFreezeScope(relTarget string, scopes []string) bool {
	if relTarget == "" || relTarget == ".." || strings.HasPrefix(relTarget, "../") {
		return false
	}
	lowTarget := strings.ToLower(strings.Trim(relTarget, "/"))
	for _, rawScope := range scopes {
		sc := strings.ToLower(strings.Trim(strings.ReplaceAll(strings.TrimSpace(rawScope), "\\", "/"), "/"))
		if sc == "" || sc == "." {
			return true
		}
		if lowTarget == sc || strings.HasPrefix(lowTarget, sc+"/") {
			return true
		}
		if strings.ContainsAny(sc, "*?[") {
			if ok, _ := path.Match(sc, lowTarget); ok {
				return true
			}
			if ok, _ := path.Match(sc, path.Base(lowTarget)); ok {
				return true
			}
		}
	}
	return false
}

// CheckTDDPreTool enforces opt-in `--tdd` discipline: editing production source files is blocked
// until a test file has been edited/touched or a test command has been executed in the session.
// Test files, Markdown docs, and JSON/YAML/TOML config files always pass with zero friction.
func CheckTDDPreTool(ctx context.Context, b Backend, sessionID string, tc agenthooks.ToolCall) (blocked bool, reason string) {
	if !LoadDisciplineConfig().TDD || !isFileMutatingTool(tc) {
		return false, ""
	}
	targets := extractWriteTargetPaths(tc.Input)
	var prodTarget string
	for _, p := range targets {
		if isProductionSourcePath(p) {
			prodTarget = p
			break
		}
	}
	if prodTarget == "" {
		return false, ""
	}
	sb, ok := b.(SessionStateBackend)
	if !ok {
		return false, ""
	}
	cap, err := sb.GetSessionCapsule(ctx, sessionID)
	if err == nil && cap != nil {
		if len(cap.VerificationRuns) > 0 || slices.ContainsFunc(cap.FilesTouched, isTestFilePath) || slices.ContainsFunc(cap.FilesModified, isTestFilePath) {
			return false, ""
		}
	}
	return true, fmt.Sprintf(
		"Nektar TDD Gate (--tdd): Write or run a failing test before editing production source %q (test files, docs, and config files are always allowed).",
		prodTarget,
	)
}

// CheckVerifyBeforeStop enforces opt-in `--require-verify` (`verification-before-completion`):
// if the agent modified code files without a subsequent passing verification command (`LastVerifyPassStep < LastEditStep`),
// it returns a continuation instruction so the agent verifies its work before completing.
// Honors `e.PreviouslyContinued` / `e.LoopCount > 0` so a session can never be trapped in an infinite loop.
func CheckVerifyBeforeStop(ctx context.Context, b Backend, e *agenthooks.StopEvent, sessionID string) string {
	if e == nil || e.PreviouslyContinued || e.LoopCount > 0 || !LoadDisciplineConfig().RequireVerify {
		return ""
	}
	sb, ok := b.(SessionStateBackend)
	if !ok {
		return ""
	}
	cap, err := sb.GetSessionCapsule(ctx, sessionID)
	if err != nil || cap == nil {
		return ""
	}
	if cap.LastEditStep <= 0 || cap.LastVerifyPassStep >= cap.LastEditStep {
		return ""
	}
	codeFiles := filterVerifiableCodeFiles(cap.FilesModified)
	if len(codeFiles) == 0 {
		return ""
	}
	shown := codeFiles
	if len(shown) > 3 {
		shown = append(shown[:3:3], fmt.Sprintf("+%d more", len(codeFiles)-3))
	}
	return fmt.Sprintf(
		"Nektar Verification Gate (--require-verify): You modified %s at step %d without a passing test/build verification after that edit (last passing verification: step %d). Run the relevant test or build command and verify exit code 0 before completing.",
		strings.Join(shown, ", "), cap.LastEditStep, cap.LastVerifyPassStep,
	)
}

// CollectScopedDeadEndWarnings returns up to 3 concise Layer-2 dead-end warnings from recent
// coding sessions in the same Space matching query, preventing sibling subagents/worktrees from
// repeating failed debugging hypotheses while keeping Verified Library notes unpolluted.
func CollectScopedDeadEndWarnings(ctx context.Context, b Backend, space, query, excludeSessionID string) []string {
	if space == "" || space == memory.PersonalSpace || strings.TrimSpace(query) == "" {
		return nil
	}
	sb, ok := b.(SessionStateBackend)
	if !ok {
		return nil
	}
	caps, err := sb.SearchDeadEndSessions(ctx, space, query, 4)
	if err != nil || len(caps) == 0 {
		return nil
	}
	var out []string
	for _, c := range caps {
		if c.SessionID == excludeSessionID || len(c.DiscardedAttempts) == 0 {
			continue
		}
		// Only warn on unpromoted/discarded Layer-2 dead-ends so resolved Layer-3 fixes aren't double-counted as failures.
		if c.PromotedSeq > 0 && !c.IsDiscarded() {
			continue
		}
		scope := strings.Join(c.FilesModified, ", ")
		if scope == "" {
			scope = strings.Join(c.FilesTouched, ", ")
		}
		if len(scope) > 72 {
			scope = scope[:69] + "..."
		}
		attempt := strings.TrimSpace(c.DiscardedAttempts[len(c.DiscardedAttempts)-1])
		goal := strings.TrimSpace(c.PromptGoal)
		if len(goal) > 80 {
			goal = goal[:77] + "..."
		}
		var line string
		switch {
		case scope != "" && goal != "":
			line = fmt.Sprintf("[%s] %s (during: %s)", scope, attempt, goal)
		case scope != "":
			line = fmt.Sprintf("[%s] %s", scope, attempt)
		default:
			line = attempt
		}
		if !slices.Contains(out, line) {
			out = append(out, line)
		}
		if len(out) >= 3 {
			break
		}
	}
	return out
}

// CompactNotePreviewAndBadge strips boilerplate YAML frontmatter and Markdown section headings
// (`caveman`-dense compaction) and tags each recalled note with its epistemic provenance badge
// (`graphify`-style `[VERIFIED]` / `[INFERRED]` / `[CONFIRMED]`).
func CompactNotePreviewAndBadge(n PrefetchNote) (badge, compact string) {
	raw := strings.ReplaceAll(strings.TrimSpace(n.Text), "\r\n", "\n")
	if strings.HasPrefix(raw, "---\n") {
		if end := strings.Index(raw[4:], "\n---\n"); end >= 0 {
			raw = strings.TrimSpace(raw[4+end+5:])
		}
	}
	var kept []string
	for ln := range strings.SplitSeq(raw, "\n") {
		t := strings.TrimSpace(ln)
		if t == "" {
			continue
		}
		// Strip pure boilerplate section labels while preserving informative titles and technical content.
		low := strings.ToLower(t)
		if low == "## problem" || low == "## verified solution" || low == "## what was verified" || low == "## verification" || low == "## files modified" {
			continue
		}
		t = strings.TrimLeft(t, "# ")
		if t != "" {
			kept = append(kept, t)
		}
	}
	compact = strings.Join(strings.Fields(strings.Join(kept, " · ")), " ")
	switch strings.ToLower(strings.TrimSpace(n.Stratum)) {
	case epistemic.StratumPrimary:
		badge = "[PRIMARY]"
	case epistemic.StratumVerified:
		badge = "[VERIFIED]"
	case epistemic.StratumAgent:
		badge = "[UNVERIFIED]"
	default:
		switch {
		case n.Class == "active_law":
			badge = "[PRIMARY]"
		case epistemic.IsVerifiedFragmentClass(n.Class):
			badge = "[VERIFIED]"
		case n.Class == "agent_note" || strings.Contains(n.Text, "by:agent_inferred") || strings.Contains(n.Text, "conf:tentative"):
			badge = "[UNVERIFIED]"
		default:
			badge = "[PRIMARY]"
		}
	}
	return badge, compact
}

// FormatInjectedContextWithDeadEnds renders verified/recalled notes plus any scoped Layer-2
// dead-end anti-loop warnings under a strictly quarantined section header.
func FormatInjectedContextWithDeadEnds(notes []PrefetchNote, deadEnds []string) string {
	base := FormatInjectedContext(notes)
	if len(deadEnds) == 0 {
		return base
	}
	var sb strings.Builder
	if base != "" {
		sb.WriteString(base)
		sb.WriteString("\n\n")
	}
	sb.WriteString("[Known Dead-Ends & Ruled Out — do not repeat blindly]\n")
	for _, d := range deadEnds {
		line := "- " + strings.Join(strings.Fields(strings.TrimSpace(d)), " ") + "\n"
		if sb.Len()+len(line) > MaxInjectedContextBytes {
			break
		}
		sb.WriteString(line)
	}
	return strings.TrimSpace(sb.String())
}

func (b *InProcessBackend) resolveInProcessPrefetchStratum(ctx context.Context, shard string, seq int64, noteClass string) string {
	if b == nil || b.Index == nil || seq <= 0 {
		return epistemic.StratumPrimary
	}
	var mod *core.Modality
	var author string
	var tainted, isAuth bool
	if db := b.Index.StoreDB(); db != nil {
		isAuth = fragstore.IsAuthorityFragment(ctx, db, shard, seq)
		if rec, gErr := db.GetFragment(shard, seq); gErr == nil && rec.Seq > 0 {
			tainted = rec.Tainted
			author = fragstore.ResolveFragmentAuthor(rec, nil)
			if prov, pErr := core.ParseProvenance(rec.Provenance); len(rec.Provenance) > 0 && pErr == nil {
				mod = prov.Modality
			}
		}
	}
	basis, _, _ := b.Index.GetNoteEpistemicBasis(ctx, shard, seq)
	stratum, _ := epistemic.Resolve(epistemic.Input{
		Modality:    mod,
		StoredBasis: basis,
		Author:      author,
		NoteClass:   noteClass,
		IsAuthority: isAuth,
		Tainted:     tainted,
	})
	return stratum
}

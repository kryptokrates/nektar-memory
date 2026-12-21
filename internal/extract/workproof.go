package extract

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// WorkStepKind categorizes one tool execution into a lean, privacy-safe work-proof signal.
type WorkStepKind string

const (
	StepOther      WorkStepKind = "other"
	StepResearch   WorkStepKind = "research"
	StepFileEdit   WorkStepKind = "file_edit"
	StepVerifyPass WorkStepKind = "verify_pass"
	StepVerifyFail WorkStepKind = "verify_fail"

	KindAutoWorkCapsule DirectiveKind = "auto_work_capsule"
)

// MemoryLayer separates Nektar's Flight Recorder from its Verified Library so dead-ends,
// typos, and raw searches are never confused with verified knowledge:
//   - LayerFlightRecorder (1): raw private step log ("searched for onions", intermediate diffs)
//   - LayerWorkingSummary (2): condensed working state + explicitly marked discarded dead-ends (14d TTL)
//   - LayerVerifiedLibrary (3): quality-gated durable memory & shareable Proof Cards
const (
	LayerFlightRecorder  = 1
	LayerWorkingSummary  = 2
	LayerVerifiedLibrary = 3
)

// QualityTier labels the epistemic strength of a session capsule or promoted memory.
const (
	QualityWorking           = "working"
	QualityDiscarded         = "discarded"
	QualitySourceBacked      = "source_backed"
	QualityConfirmedOrReused = "confirmed"
	QualityPracticalVerified = "practical_verified"
)

// ClassifiedWorkStep summarizes one tool step for SessionCapsule work-proof capture.
type ClassifiedWorkStep struct {
	Kind    WorkStepKind
	Label   string
	RelFile string
	Command string
}

// FlexShellCommand unmarshals either a plain JSON string (`"go test ./..."`) or a Codex shell argv
// array (`["bash", "-lc", "go test ./..."]` / `["powershell", "-Command", "..."]`), unwrapping outer shell launchers.
type FlexShellCommand string

func (fc *FlexShellCommand) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*fc = ""
		return nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		*fc = FlexShellCommand(strings.TrimSpace(s))
		return nil
	}
	if strings.HasPrefix(trimmed, `[`) {
		var arr []string
		if err := json.Unmarshal(data, &arr); err == nil {
			*fc = FlexShellCommand(UnwrapShellArgv(arr))
			return nil
		}
		var anyArr []any
		if err := json.Unmarshal(data, &anyArr); err == nil {
			parts := make([]string, 0, len(anyArr))
			for _, v := range anyArr {
				if s, ok := v.(string); ok && s != "" {
					parts = append(parts, s)
				}
			}
			*fc = FlexShellCommand(UnwrapShellArgv(parts))
			return nil
		}
	}
	*fc = ""
	return nil
}

// UnwrapShellArgv strips standard shell wrapper prefixes (`bash -lc`, `sh -c`, `cmd /c`, `powershell -Command`)
// from an argv array so downstream verification/research/PR detectors see the inner command cleanly.
func UnwrapShellArgv(parts []string) string {
	if len(parts) >= 3 {
		bin := strings.ToLower(filepath.Base(strings.ReplaceAll(parts[0], `\`, "/")))
		bin = strings.TrimSuffix(bin, ".exe")
		flag1 := strings.ToLower(strings.TrimSpace(parts[1]))
		switch bin {
		case "bash", "sh", "zsh", "dash", "ksh":
			if flag1 == "-c" || flag1 == "-lc" || flag1 == "-ic" {
				return strings.TrimSpace(strings.Join(parts[2:], " "))
			}
		case "cmd":
			if flag1 == "/c" || flag1 == "/k" {
				return strings.TrimSpace(strings.Join(parts[2:], " "))
			}
		case "powershell", "pwsh":
			if flag1 == "-command" || flag1 == "-c" {
				return strings.TrimSpace(strings.Join(parts[2:], " "))
			}
		}
	}
	return strings.TrimSpace(strings.Join(parts, " "))
}

type rawToolArgs struct {
	FilePath    string           `json:"file_path"`
	Path        string           `json:"path"`
	TargetFile  string           `json:"target_file"`
	Pattern     string           `json:"pattern"`
	Query       string           `json:"query"`
	URL         string           `json:"url"`
	Command     FlexShellCommand `json:"command"`
	Cmd         FlexShellCommand `json:"cmd"`
	CommandLine FlexShellCommand `json:"CommandLine"`
	OldString   string `json:"old_string"`
	NewString   string `json:"new_string"`
	OldStr      string `json:"old_str"`
	NewStr      string `json:"new_str"`
	Target      string `json:"Target"`
	Replacement string `json:"Replacement"`
	Content     string `json:"content"`
	FileText    string `json:"file_text"`
	Patch       string `json:"patch"`
	Input       string `json:"input"`
}

var (
	reUnixUserPath = regexp.MustCompile(`(?i)/(?:Users|home)/[^/\s"'` + "`" + `]+/`)
	reWinUserPath  = regexp.MustCompile(`(?i)[A-Z]:\\Users\\[^\\\s"'` + "`" + `]+\\`)
	reFailOutput   = regexp.MustCompile(`(?m)(^---\s*FAIL:|^FAIL(?:\s+\S|\s*$)|exit status [1-9]|exit code [1-9]|"exit_?code"\s*:\s*[1-9]|FAILED\b|AssertionError\b|panic:)`)
)

func decodeToolOutputForFailCheck(raw []byte) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, `"`) {
		var unquoted string
		if json.Unmarshal([]byte(trimmed), &unquoted) == nil {
			return unquoted
		}
	}
	if strings.HasPrefix(trimmed, `{`) {
		var obj map[string]any
		if json.Unmarshal([]byte(trimmed), &obj) == nil {
			var parts []string
			for _, k := range []string{"output", "stdout", "stderr", "error", "content", "text"} {
				if s, ok := obj[k].(string); ok && s != "" {
					parts = append(parts, s)
				}
			}
			if len(parts) > 0 {
				return strings.Join(parts, "\n") + "\n" + trimmed
			}
		}
	}
	return trimmed
}

// SanitizeHomePaths replaces user-specific home directory prefixes (`/Users/alice/...`, `C:\Users\alice\...`)
// with workspace-relative paths or `~/` so shared memories and Proof Cards never leak local usernames.
func SanitizeHomePaths(raw, cwd string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if cwd = strings.TrimSpace(cwd); cwd != "" {
		normCWD := strings.TrimRight(strings.ReplaceAll(cwd, `\`, "/"), "/")
		if normCWD != "" {
			s = strings.ReplaceAll(s, normCWD+"/", "")
			s = strings.ReplaceAll(s, strings.ReplaceAll(normCWD, "/", `\`)+`\`, "")
		}
		if absCWD, err := filepath.Abs(cwd); err == nil {
			slashCWD := strings.TrimRight(filepath.ToSlash(absCWD), "/") + "/"
			backCWD := strings.TrimRight(absCWD, `\`) + `\`
			s = strings.ReplaceAll(s, slashCWD, "")
			s = strings.ReplaceAll(s, backCWD, "")
		}
	}
	s = reUnixUserPath.ReplaceAllString(s, "~/")
	s = reWinUserPath.ReplaceAllString(s, `~\`)
	return s
}

func firstNonEmptyField(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func isEditToolName(lower string) bool {
	for _, kw := range []string{
		"edit", "write", "patch", "replace", "create_file", "multi_edit", "insert", "notebookedit",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func isResearchToolName(lower string) bool {
	for _, kw := range []string{
		"read", "grep", "glob", "search", "find", "list", "ls", "view", "fetch", "web", "doc", "inspect",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func isVerificationCommand(cmd string) bool {
	low := strings.ToLower(strings.TrimSpace(cmd))
	if low == "" {
		return false
	}
	for _, prefix := range []string{
		"go test", "go vet", "go build", "golangci-lint",
		"pytest", "python -m pytest", "python3 -m pytest", "ruff check", "mypy",
		"npm test", "npm run test", "npm run build", "npm run lint", "npm run check",
		"pnpm test", "pnpm run test", "pnpm build", "pnpm lint",
		"yarn test", "yarn build", "bun test",
		"cargo test", "cargo check", "cargo clippy", "cargo build",
		"vitest", "jest", "npx tsc", "tsc ", "make test", "make check", "ctest", "dotnet test", "mvn test", "gradle test",
	} {
		if strings.HasPrefix(low, prefix) || strings.Contains(low, " "+prefix) || strings.Contains(low, ";"+prefix) || strings.Contains(low, "&& "+prefix) {
			return true
		}
	}
	return false
}

func isResearchShellCommand(cmd string) bool {
	low := strings.ToLower(strings.TrimSpace(cmd))
	for _, prefix := range []string{
		"rg ", "ripgrep ", "grep ", "git log", "git show", "git diff", "git status", "git blame",
		"find ", "fd ", "cat ", "head ", "tail ", "get-content ", "select-string ",
	} {
		if strings.HasPrefix(low, prefix) {
			return true
		}
	}
	return false
}

func extractApplyPatchFile(raw string) string {
	for _, marker := range []string{"*** Update File:", "*** Add File:", "*** Delete File:", "*** Move to:"} {
		idx := strings.Index(raw, marker)
		if idx < 0 {
			continue
		}
		rest := strings.TrimSpace(raw[idx+len(marker):])
		if cut := strings.IndexAny(rest, "\r\n"); cut >= 0 {
			rest = rest[:cut]
		}
		if cut := strings.Index(rest, " @@"); cut >= 0 {
			rest = rest[:cut]
		}
		if cut := strings.Index(rest, "***"); cut >= 0 {
			rest = rest[:cut]
		}
		if f := strings.TrimSpace(rest); f != "" {
			return f
		}
	}
	return ""
}

// ClassifyToolStep deterministically categorizes one tool execution into research, file_edit,
// verify_pass, or verify_fail with zero LLM calls, secret scrubbing, and path sanitization.
func ClassifyToolStep(cwd, toolName string, inputJSON, outputBytes []byte, isError bool) ClassifiedWorkStep {
	var args rawToolArgs
	_ = json.Unmarshal(inputJSON, &args)

	lowTool := strings.ToLower(strings.TrimSpace(toolName))
	rawFile := firstNonEmptyField(args.FilePath, args.Path, args.TargetFile)
	if rawFile == "" && isEditToolName(lowTool) {
		rawFile = extractApplyPatchFile(firstNonEmptyField(args.Patch, args.Input, string(args.Command), string(inputJSON)))
	}
	relFile := SanitizeHomePaths(normalizeWorkspaceRelPath(cwd, rawFile), cwd)
	cmd := SanitizeHomePaths(scrubSessionField(firstNonEmptyField(string(args.Command), string(args.Cmd), string(args.CommandLine)), 100), cwd)
	hasMutationBody := firstNonEmptyField(args.NewString, args.NewStr, args.Replacement, args.Content, args.FileText, args.Patch) != ""

	// 1. Explicit edit/patch tools (e.g. Codex `apply_patch` which carries patch text in `command`/`input`).
	if isEditToolName(lowTool) && (relFile != "" || hasMutationBody || strings.Contains(lowTool, "patch")) {
		return ClassifiedWorkStep{
			Kind:    StepFileEdit,
			Label:   firstNonEmptyField(relFile, toolName),
			RelFile: relFile,
		}
	}

	// 2. Shell / terminal verification or research commands.
	if cmd != "" {
		decodedOut := decodeToolOutputForFailCheck(outputBytes)
		failed := isError || reFailOutput.MatchString(decodedOut)
		if isVerificationCommand(cmd) {
			if failed {
				return ClassifiedWorkStep{Kind: StepVerifyFail, Label: cmd + " (fail)", Command: cmd}
			}
			if IsNoOpVerificationOutput(cmd, decodedOut) {
				return ClassifiedWorkStep{Kind: StepVerifyNoOp, Label: cmd + " (0 tests)", Command: cmd}
			}
			return ClassifiedWorkStep{Kind: StepVerifyPass, Label: cmd + " (pass)", Command: cmd}
		}
		if isResearchShellCommand(cmd) {
			return ClassifiedWorkStep{Kind: StepResearch, Label: cmd, Command: cmd}
		}
		return ClassifiedWorkStep{Kind: StepOther, Label: cmd, Command: cmd}
	}

	// 2. File modification tools.
	if relFile != "" && (isEditToolName(lowTool) || hasMutationBody) {
		return ClassifiedWorkStep{
			Kind:    StepFileEdit,
			Label:   relFile,
			RelFile: relFile,
		}
	}

	// 3. Research / file-read / search / web-lookup tools.
	if isResearchToolName(lowTool) {
		target := firstNonEmptyField(relFile, args.Query, args.Pattern, args.URL)
		target = SanitizeHomePaths(scrubSessionField(target, 90), cwd)
		if target != "" {
			return ClassifiedWorkStep{Kind: StepResearch, Label: target, RelFile: relFile}
		}
	}

	if relFile != "" {
		return ClassifiedWorkStep{Kind: StepResearch, Label: relFile, RelFile: relFile}
	}
	return ClassifiedWorkStep{Kind: StepOther}
}

// AutoPromoteDecision describes the 3-layer classification ("Flight Recorder vs. Library"),
// quality tier, discarded dead-ends, and whether the session qualifies for Layer-3 Library promotion.
type AutoPromoteDecision struct {
	Promote           bool     `json:"promote"`
	MemoryLayer       int      `json:"memoryLayer"`
	QualityTier       string   `json:"qualityTier"`
	Reason            string   `json:"reason,omitempty"`
	SavedStepsEst     int      `json:"savedStepsEst,omitempty"`
	DiscardedAttempts []string `json:"discardedAttempts,omitempty"`
}

// ExtractDiscardedAttempts collects failed verification runs (`(fail)`) so dead-end attempts are
// preserved in the Flight Recorder / Working Summary as explicit warnings ("discarded"), never as solutions.
func ExtractDiscardedAttempts(verificationRuns []string) (discarded []string, endedWithUnresolvedFail bool) {
	seen := make(map[string]bool)
	lastWasFail := false
	for _, run := range verificationRuns {
		trimmed := strings.TrimSpace(run)
		low := strings.ToLower(trimmed)
		switch {
		case strings.HasSuffix(low, "(fail)"):
			lastWasFail = true
			if !seen[trimmed] {
				seen[trimmed] = true
				discarded = append(discarded, trimmed)
			}
		case strings.HasSuffix(low, "(pass)"):
			lastWasFail = false
		}
	}
	return discarded, lastWasFail
}

// FormatExecutedChain builds a human-readable execution flow line for Proof Cards,
// e.g. "Research (2) -> 1 dead-end discarded -> Updated 1 file -> Tests passed".
func FormatExecutedChain(researchSteps, filesModified, verificationRuns, discardedAttempts []string) string {
	var stages []string
	if len(researchSteps) > 0 {
		stages = append(stages, fmt.Sprintf("Research (%d)", len(researchSteps)))
	}
	if len(discardedAttempts) > 0 {
		stages = append(stages, fmt.Sprintf("%d dead-end(s) discarded", len(discardedAttempts)))
	}
	if len(filesModified) > 0 {
		stages = append(stages, fmt.Sprintf("Updated %d file(s)", len(filesModified)))
	}
	hasPass := false
	for _, v := range verificationRuns {
		if strings.HasSuffix(strings.ToLower(strings.TrimSpace(v)), "(pass)") {
			hasPass = true
			break
		}
	}
	switch {
	case hasPass:
		stages = append(stages, "Verification passed")
	case len(researchSteps) >= 2:
		stages = append(stages, "Sources cross-checked")
	}
	stages = append(stages, "Result sealed")
	return strings.Join(stages, " -> ")
}

// ShouldAutoPromoteWork evaluates deterministic 3-Layer Flight-Recorder -> Library quality gates:
//   - Hard Anti-Poisoning Block: if the latest verification run failed without a subsequent pass,
//     the session is marked Layer 2 `discarded` and NEVER promoted to Layer 3!
//   - Layer 3 `practical_verified` (strongest): modified >= 1 file + passing test, OR resolved a failing check (`fail -> pass`).
//   - Layer 3 `source_backed`: >= 2 distinct research sources/files + substantive >= 40-char outcome summary.
//   - Otherwise stays in Layer 1 (`FlightRecorder`) or Layer 2 (`WorkingSummary`).
func ShouldAutoPromoteWork(
	researchSteps []string,
	filesModified []string,
	verificationRuns []string,
	outcomeSummary string,
	toolCount int,
	alreadyPromoted bool,
) AutoPromoteDecision {
	return ShouldAutoPromoteTrajectory(TrajectoryPromotionInput{
		ResearchSteps:    researchSteps,
		FilesModified:    filesModified,
		VerificationRuns: verificationRuns,
		OutcomeSummary:   outcomeSummary,
		ToolCount:        toolCount,
		AlreadyPromoted:  alreadyPromoted,
	})
}

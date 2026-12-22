package memindex

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// SessionCapsuleCap bounds the local passive coding-session ring so disk usage stays bounded.
	SessionCapsuleCap = 10_000

	// UnpromotedCapsuleTTLSeconds rotates unpromoted Flight-Recorder / Working-Summary entries after 14 days
	// so dead-ends and raw exploration stay inspectable locally for two weeks without polluting durable Library memory.
	UnpromotedCapsuleTTLSeconds = 14 * 24 * 3600
)

// ErrSessionNotFound indicates a requested session_id does not exist in session_capsules.
var ErrSessionNotFound = errors.New("memindex: session capsule not found")

// MaxCapsuleTrajectorySteps bounds the chronological per-session step ring stored in SQLite.
const MaxCapsuleTrajectorySteps = 32

// CapsuleTrajectoryStep records one chronological, secret-scrubbed tool step inside SessionCapsule.
type CapsuleTrajectoryStep struct {
	Step     int    `json:"step"`
	Kind     string `json:"kind"`
	Tool     string `json:"tool,omitempty"`
	Target   string `json:"target,omitempty"`
	IOSHA256 string `json:"ioSha256,omitempty"`
	Unix     int64  `json:"ts,omitempty"`
}

// SessionCapsule stores one secret-scrubbed, zero-LLM coding-session & automatic work-proof summary.
//
// Three-Layer Model ("Flight Recorder + Library"):
//   - MemoryLayer 1: raw Flight Recorder log
//   - MemoryLayer 2: Working Summary (open or `discarded` dead-ends; rotated after 14 days if unpromoted)
//   - MemoryLayer 3: Verified Library memory (`practical_verified`, `source_backed`, or `confirmed`)
type SessionCapsule struct {
	SessionID          string                  `json:"sessionId"`
	Client             string                  `json:"client"`
	Space              string                  `json:"space"`
	CWD                string                  `json:"cwd,omitempty"`
	Branch             string                  `json:"branch,omitempty"`
	PromptGoal         string                  `json:"promptGoal"`
	FilesTouched       []string                `json:"filesTouched,omitempty"`
	CommandsRun        []string                `json:"commandsRun,omitempty"`
	ResearchSteps      []string                `json:"researchSteps,omitempty"`
	FilesModified      []string                `json:"filesModified,omitempty"`
	VerificationRuns   []string                `json:"verificationRuns,omitempty"`
	DiscardedAttempts  []string                `json:"discardedAttempts,omitempty"`
	OutcomeSummary     string                  `json:"outcomeSummary,omitempty"`
	ToolCount          int                     `json:"toolCount"`
	ToolDelta          int                     `json:"toolDelta,omitempty"`
	StepSeq            int                     `json:"stepSeq,omitempty"`
	LastEditStep       int                     `json:"lastEditStep,omitempty"`
	LastVerifyPassStep int                     `json:"lastVerifyPassStep,omitempty"`
	NoOpVerifyCount    int                     `json:"noOpVerifyCount,omitempty"`
	SessionClosed      bool                    `json:"sessionClosed,omitempty"`
	ExpectedStepCount  int                     `json:"expectedStepCount,omitempty"`
	InterruptionCount  int                     `json:"interruptionCount,omitempty"`
	Trajectory         []CapsuleTrajectoryStep `json:"trajectory,omitempty"`
	IncomingSteps      []CapsuleTrajectoryStep `json:"incomingSteps,omitempty"`
	PromotedSeq        int64                   `json:"promotedSeq,omitempty"`
	MemoryLayer        int                     `json:"memoryLayer,omitempty"`
	QualityTier        string                  `json:"qualityTier,omitempty"`
	ReuseCount         int                     `json:"reuseCount,omitempty"`
	TraceRoot          string                  `json:"traceRoot,omitempty"`
	ReceiptToken       string                  `json:"receiptToken,omitempty"`
	SavedStepsEst      int                     `json:"savedStepsEst,omitempty"`
	CreatedUnix        int64                   `json:"createdAt"`
	UpdatedUnix        int64                   `json:"updatedAt"`
	Rank               float64                 `json:"rank,omitempty"`
}

// IsDiscarded reports whether this capsule represents an unresolved failing attempt / dead-end
// that must never be injected as a verified solution.
func (c SessionCapsule) IsDiscarded() bool {
	return strings.EqualFold(strings.TrimSpace(c.QualityTier), "discarded")
}

func formatCapsuleExecutedFlow(c SessionCapsule) string {
	var stages []string
	if len(c.ResearchSteps) > 0 {
		stages = append(stages, fmt.Sprintf("Research (%d)", len(c.ResearchSteps)))
	}
	if len(c.DiscardedAttempts) > 0 {
		stages = append(stages, fmt.Sprintf("%d dead-end(s) discarded", len(c.DiscardedAttempts)))
	}
	if len(c.FilesModified) > 0 {
		stages = append(stages, fmt.Sprintf("Updated %d file(s)", len(c.FilesModified)))
	}
	hasPass := false
	for _, v := range c.VerificationRuns {
		if strings.HasSuffix(strings.ToLower(strings.TrimSpace(v)), "(pass)") {
			hasPass = true
			break
		}
	}
	switch {
	case hasPass:
		stages = append(stages, "Verification passed")
	case len(c.ResearchSteps) >= 2:
		stages = append(stages, "Sources cross-checked")
	}
	if c.PromotedSeq > 0 || c.MemoryLayer >= 3 {
		stages = append(stages, "Result sealed")
	}
	return strings.Join(stages, " -> ")
}

func humanQualityBadge(tier string) string {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "practical_verified":
		return "Practically Verified (Tests Passed)"
	case "source_backed":
		return "Source-Backed Synthesis"
	case "confirmed":
		return "Confirmed Memory"
	case "discarded":
		return "Discarded Dead-End (Flight Recorder Only)"
	default:
		return "Working Summary"
	}
}

// FormatMarkdown renders a SessionCapsule using the 5-field Proof Card structure
// (Task · Result · Evidence · Executed · Status + explicitly isolated Discarded Dead-Ends).
func (c SessionCapsule) FormatMarkdown() string {
	var sb strings.Builder
	ts := time.Unix(c.UpdatedUnix, 0).UTC().Format("2006-01-02 15:04 UTC")
	hasWorkProof := len(c.FilesModified) > 0 || len(c.VerificationRuns) > 0 || len(c.ResearchSteps) > 0
	switch {
	case c.IsDiscarded():
		sb.WriteString("# Discarded Attempt — ")
	case hasWorkProof || c.MemoryLayer >= 3:
		sb.WriteString("# Verified Agent Work — ")
	default:
		sb.WriteString("# Coding Session — ")
	}
	if goal := strings.TrimSpace(c.PromptGoal); goal != "" {
		firstLine, _, _ := strings.Cut(goal, "\n")
		if len(firstLine) > 84 {
			firstLine = firstLine[:81] + "..."
		}
		sb.WriteString(firstLine)
	} else {
		sb.WriteString(c.SessionID)
	}
	sb.WriteString("\n\n")
	fmt.Fprintf(&sb, "- **Quality Tier:** %s\n", humanQualityBadge(c.QualityTier))
	fmt.Fprintf(&sb, "- **Agent & Time:** `%s` (%s · session `%s`)\n", c.Client, ts, c.SessionID)
	if c.Branch != "" {
		fmt.Fprintf(&sb, "- **Branch:** `%s`\n", c.Branch)
	}
	if flow := formatCapsuleExecutedFlow(c); flow != "" {
		fmt.Fprintf(&sb, "- **Executed:** %s\n", flow)
	}
	if len(c.ResearchSteps) > 0 {
		sb.WriteString("- **Research & Sources:** `")
		sb.WriteString(strings.Join(c.ResearchSteps, "`, `"))
		sb.WriteString("`\n")
	}
	if len(c.FilesModified) > 0 {
		sb.WriteString("- **Files Updated:** `")
		sb.WriteString(strings.Join(c.FilesModified, "`, `"))
		sb.WriteString("`\n")
	} else if len(c.FilesTouched) > 0 {
		sb.WriteString("- **Files Touched:** `")
		sb.WriteString(strings.Join(c.FilesTouched, "`, `"))
		sb.WriteString("`\n")
	}
	// Only show passing / non-discarded checks under Verification so failed dead-ends are never misread as the fix!
	var passingOrNeutral []string
	for _, v := range c.VerificationRuns {
		if !strings.HasSuffix(strings.ToLower(strings.TrimSpace(v)), "(fail)") {
			passingOrNeutral = append(passingOrNeutral, v)
		}
	}
	if len(passingOrNeutral) > 0 {
		sb.WriteString("- **Verification:** `")
		sb.WriteString(strings.Join(passingOrNeutral, "` · `"))
		sb.WriteString("`\n")
	} else if len(c.CommandsRun) > 0 && len(c.DiscardedAttempts) == 0 {
		sb.WriteString("- **Commands:** `")
		sb.WriteString(strings.Join(c.CommandsRun, "` · `"))
		sb.WriteString("`\n")
	}
	if c.SavedStepsEst > 0 && !c.IsDiscarded() {
		fmt.Fprintf(&sb, "- **Reusable Value:** Saves ~%d redundant exploration/test steps on future tasks\n", c.SavedStepsEst)
	}
	if c.ReuseCount > 0 {
		fmt.Fprintf(&sb, "- **Reused:** %d time(s) by subsequent agents\n", c.ReuseCount)
	}
	if c.TraceRoot != "" {
		fmt.Fprintf(&sb, "- **Work Log Fingerprint:** `%s`\n", c.TraceRoot)
	}
	if c.ReceiptToken != "" {
		fmt.Fprintf(&sb, "- **Receipt:** `%s`\n", c.ReceiptToken)
	}
	if strings.TrimSpace(c.PromptGoal) != "" {
		sb.WriteString("\n## Problem / Goal\n\n")
		sb.WriteString(strings.TrimSpace(c.PromptGoal))
		sb.WriteString("\n")
	}
	if strings.TrimSpace(c.OutcomeSummary) != "" {
		if c.IsDiscarded() {
			sb.WriteString("\n## Unresolved Attempt (Not a Verified Solution)\n\n")
		} else {
			sb.WriteString("\n## Verified Solution\n\n")
		}
		sb.WriteString(strings.TrimSpace(c.OutcomeSummary))
		sb.WriteString("\n")
	}
	if len(c.DiscardedAttempts) > 0 {
		sb.WriteString("\n## Discarded Dead-Ends (Do Not Repeat)\n\n")
		for _, d := range c.DiscardedAttempts {
			fmt.Fprintf(&sb, "- ⚠ Discarded: `%s`\n", d)
		}
	}
	return sb.String()
}

func dedupBoundedStrings(existing, incoming []string, capN int) []string {
	seen := make(map[string]bool, len(existing)+len(incoming))
	out := make([]string, 0, len(existing)+len(incoming))
	for _, list := range [][]string{existing, incoming} {
		for _, raw := range list {
			s := strings.TrimSpace(raw)
			if s == "" || seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
			if capN > 0 && len(out) >= capN {
				return out
			}
		}
	}
	return out
}

func inferCapsuleDefaults(c *SessionCapsule) {
	var disc []string
	seen := make(map[string]bool)
	lastWasFail := false
	hasPass := false
	for _, run := range c.VerificationRuns {
		t := strings.TrimSpace(run)
		low := strings.ToLower(t)
		switch {
		case strings.HasSuffix(low, "(fail)"):
			lastWasFail = true
			if !seen[t] {
				seen[t] = true
				disc = append(disc, t)
			}
		case strings.HasSuffix(low, "(pass)"):
			lastWasFail = false
			hasPass = true
		}
	}
	c.DiscardedAttempts = dedupBoundedStrings(c.DiscardedAttempts, disc, 15)
	c.DiscardedAttempts = dedupBoundedStrings(c.DiscardedAttempts, detectCapsuleTrajectoryLoops(c.Trajectory), 15)
	if c.PromotedSeq > 0 {
		c.MemoryLayer = 3
		if c.QualityTier == "" || c.QualityTier == "working" || c.QualityTier == "discarded" {
			chronologicalPass := hasPass && (c.LastEditStep == 0 || c.LastVerifyPassStep > c.LastEditStep)
			switch {
			case chronologicalPass:
				c.QualityTier = "practical_verified"
			case len(c.FilesModified) == 0 && c.LastEditStep == 0 && len(c.ResearchSteps) >= 2:
				c.QualityTier = "source_backed"
			default:
				c.QualityTier = "confirmed"
			}
		}
		return
	}
	if lastWasFail {
		c.MemoryLayer = 2
		c.QualityTier = "discarded"
		return
	}
	if c.MemoryLayer <= 0 {
		if len(c.ResearchSteps) == 0 && len(c.FilesModified) == 0 && strings.TrimSpace(c.OutcomeSummary) == "" {
			c.MemoryLayer = 1
		} else {
			c.MemoryLayer = 2
		}
	}
	if strings.TrimSpace(c.QualityTier) == "" {
		c.QualityTier = "working"
	}
}

const sessionSelectCols = `session_id, client, space, cwd, branch, prompt_goal, files_touched, commands_run,
	research_steps, files_modified, verification_runs, discarded_attempts, outcome_summary, tool_count, promoted_seq,
	memory_layer, quality_tier, reuse_count, trace_root, receipt_token, saved_steps_est,
	step_seq, last_edit_step, last_verify_pass_step, noop_verify_count, trajectory_json, created_unix, updated_unix`

const sessionSelectColsAliased = `c.session_id, c.client, c.space, c.cwd, c.branch, c.prompt_goal, c.files_touched, c.commands_run,
	c.research_steps, c.files_modified, c.verification_runs, c.discarded_attempts, c.outcome_summary, c.tool_count, c.promoted_seq,
	c.memory_layer, c.quality_tier, c.reuse_count, c.trace_root, c.receipt_token, c.saved_steps_est,
	c.step_seq, c.last_edit_step, c.last_verify_pass_step, c.noop_verify_count, c.trajectory_json, c.created_unix, c.updated_unix`

// UpsertSessionCapsule inserts or merges a coding-session capsule, refreshes its FTS5 index row,
// and rotates unpromoted Layer-1/2 entries older than 14 days.
func (idx *Index) UpsertSessionCapsule(ctx context.Context, cap SessionCapsule) error {
	if idx == nil || idx.db == nil {
		return nil
	}
	sid := strings.TrimSpace(cap.SessionID)
	if sid == "" {
		return fmt.Errorf("memindex: sessionId is required")
	}
	space := strings.TrimSpace(cap.Space)
	if space == "" {
		space = "personal"
	}
	client := strings.TrimSpace(cap.Client)
	if client == "" {
		client = "agent"
	}
	now := time.Now().Unix()
	if cap.UpdatedUnix <= 0 {
		cap.UpdatedUnix = now
	}
	if cap.CreatedUnix <= 0 {
		cap.CreatedUnix = cap.UpdatedUnix
	}
	sanitizeSessionCapsule(&cap)

	return idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		if strings.TrimSpace(cap.CWD) != "" {
			bindSpaceRepoRootTx(ctx, tx, space, cap.CWD)
		}
		var prevFilesJSON, prevCmdsJSON, prevResJSON, prevModJSON, prevVerJSON, prevDiscJSON, prevTrajJSON string
		var prevGoal, prevOutcome, prevBranch, prevCWD, prevTraceRoot, prevReceipt, prevTier string
		var prevTools, prevSavedEst, prevLayer, prevReuse, prevStepSeq, prevEditStep, prevPassStep, prevNoOp int
		var prevPromoted, prevCreated int64
		err := tx.QueryRowContext(ctx,
			`SELECT cwd, branch, prompt_goal, files_touched, commands_run, research_steps, files_modified,
			        verification_runs, discarded_attempts, outcome_summary, tool_count, promoted_seq,
			        memory_layer, quality_tier, reuse_count, trace_root, receipt_token,
			        saved_steps_est, step_seq, last_edit_step, last_verify_pass_step, noop_verify_count,
			        trajectory_json, created_unix
			 FROM session_capsules WHERE session_id = ?`, sid).
			Scan(&prevCWD, &prevBranch, &prevGoal, &prevFilesJSON, &prevCmdsJSON, &prevResJSON, &prevModJSON,
				&prevVerJSON, &prevDiscJSON, &prevOutcome, &prevTools, &prevPromoted,
				&prevLayer, &prevTier, &prevReuse, &prevTraceRoot, &prevReceipt,
				&prevSavedEst, &prevStepSeq, &prevEditStep, &prevPassStep, &prevNoOp,
				&prevTrajJSON, &prevCreated)
		if err == nil {
			var pf, pc, pr, pm, pv, pd []string
			var pt []CapsuleTrajectoryStep
			_ = json.Unmarshal([]byte(prevFilesJSON), &pf)
			_ = json.Unmarshal([]byte(prevCmdsJSON), &pc)
			_ = json.Unmarshal([]byte(prevResJSON), &pr)
			_ = json.Unmarshal([]byte(prevModJSON), &pm)
			_ = json.Unmarshal([]byte(prevVerJSON), &pv)
			_ = json.Unmarshal([]byte(prevDiscJSON), &pd)
			_ = json.Unmarshal([]byte(prevTrajJSON), &pt)
			cap.FilesTouched = dedupBoundedStrings(pf, cap.FilesTouched, 40)
			cap.CommandsRun = dedupBoundedStrings(pc, cap.CommandsRun, 25)
			cap.ResearchSteps = dedupBoundedStrings(pr, cap.ResearchSteps, 15)
			cap.FilesModified = dedupBoundedStrings(pm, cap.FilesModified, 25)
			cap.VerificationRuns = dedupBoundedStrings(pv, cap.VerificationRuns, 15)
			cap.DiscardedAttempts = dedupBoundedStrings(pd, cap.DiscardedAttempts, 15)
			if strings.TrimSpace(cap.PromptGoal) == "" {
				cap.PromptGoal = prevGoal
			}
			if strings.TrimSpace(cap.OutcomeSummary) == "" {
				cap.OutcomeSummary = prevOutcome
			}
			if strings.TrimSpace(cap.Branch) == "" {
				cap.Branch = prevBranch
			}
			if strings.TrimSpace(cap.CWD) == "" {
				cap.CWD = prevCWD
			}
			if cap.ToolDelta > 0 {
				cap.ToolCount = prevTools + cap.ToolDelta
			} else if cap.ToolCount < prevTools {
				cap.ToolCount = prevTools
			}
			if cap.PromotedSeq == 0 {
				cap.PromotedSeq = prevPromoted
			}
			if cap.MemoryLayer < prevLayer {
				cap.MemoryLayer = prevLayer
			}
			if strings.TrimSpace(cap.QualityTier) == "" {
				cap.QualityTier = prevTier
			}
			if cap.ReuseCount < prevReuse {
				cap.ReuseCount = prevReuse
			}
			if strings.TrimSpace(cap.TraceRoot) == "" {
				cap.TraceRoot = prevTraceRoot
			}
			if strings.TrimSpace(cap.ReceiptToken) == "" {
				cap.ReceiptToken = prevReceipt
			}
			if cap.SavedStepsEst < prevSavedEst {
				cap.SavedStepsEst = prevSavedEst
			}
			if prevCreated > 0 {
				cap.CreatedUnix = prevCreated
			}
			acc := mergeCapsuleTrajectory(
				capsuleTrajectoryAcc{stepSeq: prevStepSeq, lastEdit: prevEditStep, lastPass: prevPassStep, noOpCount: prevNoOp, steps: pt},
				capsuleTrajectoryAcc{stepSeq: cap.StepSeq, lastEdit: cap.LastEditStep, lastPass: cap.LastVerifyPassStep, noOpCount: cap.NoOpVerifyCount, steps: cap.Trajectory},
				cap.IncomingSteps,
			)
			cap.StepSeq, cap.LastEditStep, cap.LastVerifyPassStep, cap.NoOpVerifyCount, cap.Trajectory = acc.stepSeq, acc.lastEdit, acc.lastPass, acc.noOpCount, acc.steps
		} else {
			cap.FilesTouched = dedupBoundedStrings(nil, cap.FilesTouched, 40)
			cap.CommandsRun = dedupBoundedStrings(nil, cap.CommandsRun, 25)
			cap.ResearchSteps = dedupBoundedStrings(nil, cap.ResearchSteps, 15)
			cap.FilesModified = dedupBoundedStrings(nil, cap.FilesModified, 25)
			cap.VerificationRuns = dedupBoundedStrings(nil, cap.VerificationRuns, 15)
			cap.DiscardedAttempts = dedupBoundedStrings(nil, cap.DiscardedAttempts, 15)
			if cap.ToolCount == 0 && cap.ToolDelta > 0 {
				cap.ToolCount = cap.ToolDelta
			}
			acc := mergeCapsuleTrajectory(
				capsuleTrajectoryAcc{},
				capsuleTrajectoryAcc{stepSeq: cap.StepSeq, lastEdit: cap.LastEditStep, lastPass: cap.LastVerifyPassStep, noOpCount: cap.NoOpVerifyCount, steps: cap.Trajectory},
				cap.IncomingSteps,
			)
			cap.StepSeq, cap.LastEditStep, cap.LastVerifyPassStep, cap.NoOpVerifyCount, cap.Trajectory = acc.stepSeq, acc.lastEdit, acc.lastPass, acc.noOpCount, acc.steps
		}
		cap.IncomingSteps = nil
		inferCapsuleDefaults(&cap)

		filesJSON, _ := json.Marshal(cap.FilesTouched)
		cmdsJSON, _ := json.Marshal(cap.CommandsRun)
		resJSON, _ := json.Marshal(cap.ResearchSteps)
		modJSON, _ := json.Marshal(cap.FilesModified)
		verJSON, _ := json.Marshal(cap.VerificationRuns)
		discJSON, _ := json.Marshal(cap.DiscardedAttempts)
		trajJSON, _ := json.Marshal(cap.Trajectory)

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO session_capsules(
				session_id, client, space, cwd, branch, prompt_goal, files_touched, commands_run,
				research_steps, files_modified, verification_runs, discarded_attempts, outcome_summary,
				tool_count, promoted_seq, memory_layer, quality_tier, reuse_count,
				trace_root, receipt_token, saved_steps_est,
				step_seq, last_edit_step, last_verify_pass_step, noop_verify_count, trajectory_json,
				created_unix, updated_unix
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(session_id) DO UPDATE SET
				client = excluded.client,
				space = excluded.space,
				cwd = excluded.cwd,
				branch = excluded.branch,
				prompt_goal = excluded.prompt_goal,
				files_touched = excluded.files_touched,
				commands_run = excluded.commands_run,
				research_steps = excluded.research_steps,
				files_modified = excluded.files_modified,
				verification_runs = excluded.verification_runs,
				discarded_attempts = excluded.discarded_attempts,
				outcome_summary = excluded.outcome_summary,
				tool_count = excluded.tool_count,
				promoted_seq = excluded.promoted_seq,
				memory_layer = excluded.memory_layer,
				quality_tier = excluded.quality_tier,
				reuse_count = excluded.reuse_count,
				trace_root = excluded.trace_root,
				receipt_token = excluded.receipt_token,
				saved_steps_est = excluded.saved_steps_est,
				step_seq = excluded.step_seq,
				last_edit_step = excluded.last_edit_step,
				last_verify_pass_step = excluded.last_verify_pass_step,
				noop_verify_count = excluded.noop_verify_count,
				trajectory_json = excluded.trajectory_json,
				updated_unix = excluded.updated_unix`,
			sid, client, space, strings.TrimSpace(cap.CWD), strings.TrimSpace(cap.Branch),
			strings.TrimSpace(cap.PromptGoal), string(filesJSON), string(cmdsJSON),
			string(resJSON), string(modJSON), string(verJSON), string(discJSON),
			strings.TrimSpace(cap.OutcomeSummary), cap.ToolCount, cap.PromotedSeq,
			cap.MemoryLayer, cap.QualityTier, cap.ReuseCount,
			strings.TrimSpace(cap.TraceRoot), strings.TrimSpace(cap.ReceiptToken), cap.SavedStepsEst,
			cap.StepSeq, cap.LastEditStep, cap.LastVerifyPassStep, cap.NoOpVerifyCount, string(trajJSON),
			cap.CreatedUnix, cap.UpdatedUnix,
		); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `DELETE FROM session_capsules_fts WHERE session_id = ?`, sid); err != nil {
			return err
		}
		ftsFiles := strings.TrimSpace(strings.Join(cap.FilesTouched, " ") + " " + strings.Join(cap.FilesModified, " ") + " " + strings.Join(cap.ResearchSteps, " "))
		ftsCmds := strings.TrimSpace(strings.Join(cap.CommandsRun, " ") + " " + strings.Join(cap.VerificationRuns, " ") + " " + strings.Join(cap.DiscardedAttempts, " "))
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO session_capsules_fts(session_id, space, prompt_goal, files_touched, commands_run, outcome_summary)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			sid, space, strings.TrimSpace(cap.PromptGoal), ftsFiles, ftsCmds, strings.TrimSpace(cap.OutcomeSummary),
		); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM session_capsules_fts_v2 WHERE session_id = ?`, sid); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO session_capsules_fts_v2(session_id, space, prompt_goal, files_touched, commands_run, outcome_summary)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			sid, space, strings.TrimSpace(cap.PromptGoal), ftsFiles, ftsCmds, strings.TrimSpace(cap.OutcomeSummary),
		); err != nil {
			return err
		}

		// 14-day TTL rotation for unpromoted Layer-1/2 Flight-Recorder / Working-Summary rows
		// (promoted Layer-3 Library memories have promoted_seq > 0 and are never TTL-expired).
		ttlCutoff := cap.UpdatedUnix - UnpromotedCapsuleTTLSeconds
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM session_capsules WHERE session_id != ? AND promoted_seq = 0 AND updated_unix < ?`,
			sid, ttlCutoff); err != nil {
			return err
		}

		// Ring-buffer cap for total stored session rows.
		_, err = tx.ExecContext(ctx,
			`DELETE FROM session_capsules WHERE session_id NOT IN (
				SELECT session_id FROM session_capsules ORDER BY promoted_seq > 0 DESC, updated_unix DESC LIMIT ?
			)`, SessionCapsuleCap)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx,
			`DELETE FROM session_capsules_fts WHERE session_id NOT IN (SELECT session_id FROM session_capsules)`)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx,
			`DELETE FROM session_capsules_fts_v2 WHERE session_id NOT IN (SELECT session_id FROM session_capsules)`)
		return err
	})
}

func scanSessionCapsuleRow(scanner interface{ Scan(dest ...any) error }, includeRank bool) (SessionCapsule, error) {
	var c SessionCapsule
	var filesJSON, cmdsJSON, resJSON, modJSON, verJSON, discJSON, trajJSON string
	var err error
	if includeRank {
		err = scanner.Scan(
			&c.SessionID, &c.Client, &c.Space, &c.CWD, &c.Branch, &c.PromptGoal,
			&filesJSON, &cmdsJSON, &resJSON, &modJSON, &verJSON, &discJSON,
			&c.OutcomeSummary, &c.ToolCount, &c.PromotedSeq,
			&c.MemoryLayer, &c.QualityTier, &c.ReuseCount,
			&c.TraceRoot, &c.ReceiptToken, &c.SavedStepsEst,
			&c.StepSeq, &c.LastEditStep, &c.LastVerifyPassStep, &c.NoOpVerifyCount, &trajJSON,
			&c.CreatedUnix, &c.UpdatedUnix, &c.Rank,
		)
	} else {
		err = scanner.Scan(
			&c.SessionID, &c.Client, &c.Space, &c.CWD, &c.Branch, &c.PromptGoal,
			&filesJSON, &cmdsJSON, &resJSON, &modJSON, &verJSON, &discJSON,
			&c.OutcomeSummary, &c.ToolCount, &c.PromotedSeq,
			&c.MemoryLayer, &c.QualityTier, &c.ReuseCount,
			&c.TraceRoot, &c.ReceiptToken, &c.SavedStepsEst,
			&c.StepSeq, &c.LastEditStep, &c.LastVerifyPassStep, &c.NoOpVerifyCount, &trajJSON,
			&c.CreatedUnix, &c.UpdatedUnix,
		)
	}
	if err != nil {
		return SessionCapsule{}, err
	}
	_ = json.Unmarshal([]byte(filesJSON), &c.FilesTouched)
	_ = json.Unmarshal([]byte(cmdsJSON), &c.CommandsRun)
	_ = json.Unmarshal([]byte(resJSON), &c.ResearchSteps)
	_ = json.Unmarshal([]byte(modJSON), &c.FilesModified)
	_ = json.Unmarshal([]byte(verJSON), &c.VerificationRuns)
	_ = json.Unmarshal([]byte(discJSON), &c.DiscardedAttempts)
	_ = json.Unmarshal([]byte(trajJSON), &c.Trajectory)
	return c, nil
}

// SearchSessions performs BM25 FTS5 search over captured coding sessions (or lists newest sessions when query == "").
func (idx *Index) SearchSessions(ctx context.Context, query, space string, limit int) ([]SessionCapsule, error) {
	if idx == nil || idx.db == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}
	sp := strings.TrimSpace(space)
	ftsQ := buildFTSQuery(query)

	rdb, unlock := idx.db.ReadConn()
	defer unlock()

	var (
		rows *sql.Rows
		err  error
	)
	if ftsQ == "" {
		if sp != "" {
			rows, err = rdb.QueryContext(ctx,
				`SELECT `+sessionSelectCols+` FROM session_capsules WHERE space = ? ORDER BY updated_unix DESC LIMIT ?`, sp, limit)
		} else {
			rows, err = rdb.QueryContext(ctx,
				`SELECT `+sessionSelectCols+` FROM session_capsules ORDER BY updated_unix DESC LIMIT ?`, limit)
		}
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []SessionCapsule
		for rows.Next() {
			if c, sErr := scanSessionCapsuleRow(rows, false); sErr == nil {
				out = append(out, c)
			}
		}
		return out, rows.Err()
	}

	if sp != "" {
		rows, err = rdb.QueryContext(ctx,
			`SELECT `+sessionSelectColsAliased+`, bm25(session_capsules_fts_v2) AS r
			 FROM session_capsules_fts_v2
			 JOIN session_capsules c ON c.session_id = session_capsules_fts_v2.session_id
			 WHERE session_capsules_fts_v2 MATCH ? AND c.space = ?
			 ORDER BY r ASC, c.updated_unix DESC LIMIT ?`, ftsQ, sp, limit)
	} else {
		rows, err = rdb.QueryContext(ctx,
			`SELECT `+sessionSelectColsAliased+`, bm25(session_capsules_fts_v2) AS r
			 FROM session_capsules_fts_v2
			 JOIN session_capsules c ON c.session_id = session_capsules_fts_v2.session_id
			 WHERE session_capsules_fts_v2 MATCH ?
			 ORDER BY r ASC, c.updated_unix DESC LIMIT ?`, ftsQ, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SessionCapsule
	for rows.Next() {
		if c, sErr := scanSessionCapsuleRow(rows, true); sErr == nil {
			out = append(out, c)
		}
	}
	return out, rows.Err()
}

// GetSessionCapsule fetches a single SessionCapsule by session_id.
func (idx *Index) GetSessionCapsule(ctx context.Context, sessionID string) (*SessionCapsule, error) {
	if idx == nil || idx.db == nil {
		return nil, ErrSessionNotFound
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()
	row := rdb.QueryRowContext(ctx,
		`SELECT `+sessionSelectCols+` FROM session_capsules WHERE session_id = ?`, strings.TrimSpace(sessionID))
	c, err := scanSessionCapsuleRow(row, false)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrSessionNotFound
		}
		return nil, err
	}
	return &c, nil
}

// MarkSessionPromoted records the durable Space fragment seq, Layer 3 status, quality tier,
// and optional receipt/trace metadata when a session capsule enters the Verified Library.
func (idx *Index) MarkSessionPromoted(ctx context.Context, sessionID string, promotedSeq int64, meta ...string) error {
	if idx == nil || idx.db == nil {
		return nil
	}
	var receiptTok, traceRoot, qualityTier string
	if len(meta) > 0 {
		receiptTok = strings.TrimSpace(meta[0])
	}
	if len(meta) > 1 {
		traceRoot = strings.TrimSpace(meta[1])
	}
	if len(meta) > 2 {
		qualityTier = strings.TrimSpace(meta[2])
	}
	return idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE session_capsules
			 SET promoted_seq = ?,
			     memory_layer = 3,
			     quality_tier = CASE WHEN ? != '' THEN ? WHEN quality_tier IN ('', 'working', 'discarded') THEN 'confirmed' ELSE quality_tier END,
			     receipt_token = CASE WHEN ? != '' THEN ? ELSE receipt_token END,
			     trace_root = CASE WHEN ? != '' THEN ? ELSE trace_root END,
			     updated_unix = ?
			 WHERE session_id = ?`,
			promotedSeq, qualityTier, qualityTier, receiptTok, receiptTok, traceRoot, traceRoot, time.Now().Unix(), strings.TrimSpace(sessionID))
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return ErrSessionNotFound
		}
		return nil
	})
}

// IncrementPromotedSessionReuse records that a promoted Layer-3 work memory was recalled & reused by an agent.
func (idx *Index) IncrementPromotedSessionReuse(ctx context.Context, space string, promotedSeq int64) {
	if idx == nil || idx.db == nil || promotedSeq <= 0 {
		return
	}
	_ = idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`UPDATE session_capsules SET reuse_count = reuse_count + 1 WHERE space = ? AND promoted_seq = ?`,
			strings.TrimSpace(space), promotedSeq)
		return err
	})
}

// DeleteSessionCapsule deletes a session capsule from both session_capsules and session_capsules_fts.
func (idx *Index) DeleteSessionCapsule(ctx context.Context, sessionID string) error {
	if idx == nil || idx.db == nil {
		return nil
	}
	sid := strings.TrimSpace(sessionID)
	return idx.db.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM session_capsules_fts WHERE session_id = ?`, sid); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM session_capsules_fts_v2 WHERE session_id = ?`, sid); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM session_capsules WHERE session_id = ?`, sid)
		return err
	})
}

// CountSessions returns the total number of stored session capsules (optionally scoped to space).
func (idx *Index) CountSessions(ctx context.Context, space string) int {
	if idx == nil || idx.db == nil {
		return 0
	}
	rdb, unlock := idx.db.ReadConn()
	defer unlock()
	var n int
	if sp := strings.TrimSpace(space); sp != "" {
		_ = rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM session_capsules WHERE space = ?`, sp).Scan(&n)
	} else {
		_ = rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM session_capsules`).Scan(&n)
	}
	return n
}

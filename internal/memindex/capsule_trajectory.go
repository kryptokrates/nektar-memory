package memindex

import (
	"fmt"
	"strings"
)

type capsuleTrajectoryAcc struct {
	stepSeq   int
	lastEdit  int
	lastPass  int
	noOpCount int
	steps     []CapsuleTrajectoryStep
}

func mergeCapsuleTrajectory(prev, fallback capsuleTrajectoryAcc, incoming []CapsuleTrajectoryStep) capsuleTrajectoryAcc {
	out := capsuleTrajectoryAcc{
		stepSeq:   max(prev.stepSeq, fallback.stepSeq),
		lastEdit:  max(prev.lastEdit, fallback.lastEdit),
		lastPass:  max(prev.lastPass, fallback.lastPass),
		noOpCount: max(prev.noOpCount, fallback.noOpCount),
	}
	base := prev.steps
	if len(base) == 0 && len(fallback.steps) > 0 {
		base = append([]CapsuleTrajectoryStep(nil), fallback.steps...)
	}
	merged := make([]CapsuleTrajectoryStep, 0, len(base)+len(incoming))
	for _, s := range base {
		merged = append(merged, s)
		if s.Step > out.stepSeq {
			out.stepSeq = s.Step
		}
	}
	for _, inc := range incoming {
		if inc.Step <= out.stepSeq {
			out.stepSeq++
			inc.Step = out.stepSeq
		} else {
			out.stepSeq = inc.Step
		}
		switch inc.Kind {
		case "file_edit":
			out.lastEdit = inc.Step
		case "verify_pass":
			out.lastPass = inc.Step
		case "verify_noop":
			out.noOpCount++
		}
		merged = append(merged, inc)
	}
	if len(merged) > MaxCapsuleTrajectorySteps {
		merged = merged[len(merged)-MaxCapsuleTrajectorySteps:]
	}
	out.steps = merged
	return out
}

func detectCapsuleTrajectoryLoops(steps []CapsuleTrajectoryStep) []string {
	if len(steps) < 3 {
		return nil
	}
	counts := make(map[string]int)
	var order []string
	labels := make(map[string]string)
	for _, s := range steps {
		if s.Kind != "verify_fail" && s.Kind != "gate_denied" {
			continue
		}
		tgt := strings.TrimSpace(s.Target)
		if tgt == "" {
			tgt = strings.TrimSpace(s.Tool)
		}
		if tgt == "" {
			continue
		}
		key := s.Kind + "\x00" + strings.ToLower(tgt)
		if counts[key] == 0 {
			order = append(order, key)
			labels[key] = tgt
		}
		counts[key]++
	}
	var out []string
	for _, k := range order {
		if counts[k] >= 3 {
			out = append(out, fmt.Sprintf("loop: %s (failed %dx)", labels[k], counts[k]))
		}
	}
	return out
}

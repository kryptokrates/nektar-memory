package hooks

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// ResolvePreHookTimeout returns the effective fail-open timeout for SessionStart, UserPromptSubmit,
// and PreToolUse hooks. Defaults to 180 ms in normal production builds so IDE/CLI latency stays
// imperceptible, widens to 750 ms when compiled with `-race` so parallel CI race instrumentation
// never drops recalls to `{}`, and honors `NEKTAR_PREHOOK_TIMEOUT_MS` (clamped to 50..5000 ms).
func ResolvePreHookTimeout() time.Duration {
	if raw := strings.TrimSpace(os.Getenv("NEKTAR_PREHOOK_TIMEOUT_MS")); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil {
			if ms < 50 {
				ms = 50
			} else if ms > 5000 {
				ms = 5000
			}
			return time.Duration(ms) * time.Millisecond
		}
	}
	if raceDetectorEnabled {
		return 750 * time.Millisecond
	}
	return 180 * time.Millisecond
}

// ResolveDaemonProbeTimeout returns the loopback `/v1/health` probe budget before falling back.
func ResolveDaemonProbeTimeout() time.Duration {
	if raceDetectorEnabled {
		return 150 * time.Millisecond
	}
	budget := ResolvePreHookTimeout() / 4
	if budget < 35*time.Millisecond {
		return 35 * time.Millisecond
	}
	if budget > 250*time.Millisecond {
		return 250 * time.Millisecond
	}
	return budget
}

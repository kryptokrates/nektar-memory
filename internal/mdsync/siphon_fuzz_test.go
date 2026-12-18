package mdsync

import (
	"strings"
	"testing"
)

func FuzzParseMarkdownPlanAndLockSiphon(f *testing.F) {
	f.Add("# Note\n\n## Vault\n> [!LOCK]\n> Secret IBAN CH93-0076-2011\n")
	f.Add("---\nvisibility: only-me\n---\n# Secret File\nTop secret body.\n")
	f.Add("## A\n> [!ONLY-ME]\n> Line 1\n> Line 2\n\n## B\nPublic text.\n")
	f.Add("```markdown\n> [!LOCK]\n> Inside fence is literal\n```\n")
	f.Add("## Stub\n> [!LOCKED]\n> Sealed in Nektar (`Only Me` · `space#1` · `eh:deadbeef`)\n")
	f.Add("")

	f.Fuzz(func(t *testing.T, raw string) {
		norm := normalizeMarkdownBytes([]byte(raw))
		plan := ParseMarkdownPlan("notes/fuzz.md", norm)
		for _, sec := range plan.Sections {
			if sec.StartByte < 0 || sec.EndByte < sec.StartByte || sec.EndByte > len(norm) {
				t.Fatalf("section byte span out of bounds: [%d,%d) len=%d", sec.StartByte, sec.EndByte, len(norm))
			}
		}
		reps := make([]StubReplacement, 0, len(plan.OnlyMeBlocks))
		for i, blk := range plan.OnlyMeBlocks {
			if blk.StartByte < 0 || blk.EndByte < blk.StartByte || blk.EndByte > len(norm) {
				t.Fatalf("only-me block span out of bounds: [%d,%d) len=%d", blk.StartByte, blk.EndByte, len(norm))
			}
			reps = append(reps, StubReplacement{
				StartByte:   blk.StartByte,
				EndByte:     blk.EndByte,
				Replacement: FormatLockedStub("fuzz", int64(i+1), "deadbeef"),
			})
		}
		if len(reps) > 0 {
			out := ApplyStubReplacements(norm, reps)
			if !strings.Contains(string(out), "[!LOCKED]") {
				t.Fatalf("expected [!LOCKED] stub after replacement")
			}
		}
	})
}

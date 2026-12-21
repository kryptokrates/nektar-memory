package extract_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-memory/internal/extract"
)

func FuzzExtractDirectivesAndWorkSteps(f *testing.F) {
	f.Add("Remember: always compile with CGO_ENABLED=0", "project/nektar")
	f.Add("From now on, never use force push on main", "project/nektar")
	f.Add("In this repo, don't use time.Sleep in tests", "project/app")
	f.Add("[\"bash\", \"-lc\", \"go test -race ./...\"]", "personal")
	f.Add("> [!LOCK]\n> secret vault block\n\nNormal note", "personal")
	f.Add("\x00\xff\xfe{{{[[[LOCK]]]}}}", "")

	synthLiveKey := "sk_" + "live_" + strings.Repeat("9aBcDeFg", 3)

	f.Fuzz(func(t *testing.T, rawText, space string) {
		// 1. Directive extractor must never panic on arbitrary UTF-8 / binary inputs.
		_ = extract.ExtractDirectives(rawText, space)

		// 2. FlexShellCommand JSON unmarshaler must handle arbitrary strings/arrays/malformed JSON without panicking.
		var fc extract.FlexShellCommand
		_ = json.Unmarshal([]byte(rawText), &fc)

		// 3. Secret scrubber invariant: if a live Stripe-format token is present, Scrub must never pass it unflagged.
		withSecret := rawText + " API_KEY=" + synthLiveKey
		sr := guard.Scrub(withSecret)
		if sr.Verdict == guard.ScrubClean && strings.Contains(sr.SanitizedText, synthLiveKey) {
			t.Fatalf("guard.Scrub marked live secret token clean: %+v", sr)
		}
	})
}

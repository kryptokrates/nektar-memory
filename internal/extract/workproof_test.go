package extract

import (
	"strings"
	"testing"
)

func TestClassifyToolStepAndPathSanitization(t *testing.T) {
	s1 := ClassifyToolStep("/Users/alice/repo", "Edit", []byte(`{"file_path":"/Users/alice/repo/internal/auth/jwt.go","old_string":"a","new_string":"b"}`), nil, false)
	if s1.Kind != StepFileEdit || s1.RelFile != "internal/auth/jwt.go" {
		t.Fatalf("expected file_edit internal/auth/jwt.go, got %+v", s1)
	}

	s2 := ClassifyToolStep("/Users/alice/repo", "Bash", []byte(`{"command":"go test ./internal/auth/..."}`), []byte("--- FAIL: TestJWT\nFAIL"), true)
	if s2.Kind != StepVerifyFail || !strings.HasSuffix(s2.Label, "(fail)") {
		t.Fatalf("expected verify_fail, got %+v", s2)
	}

	s3 := ClassifyToolStep("/Users/alice/repo", "Bash", []byte(`{"command":"go test ./internal/auth/..."}`), []byte("ok  \trepo/internal/auth\t0.12s"), false)
	if s3.Kind != StepVerifyPass || !strings.HasSuffix(s3.Label, "(pass)") {
		t.Fatalf("expected verify_pass, got %+v", s3)
	}

	s4 := ClassifyToolStep("/Users/alice/repo", "Grep", []byte(`{"pattern":"VerifyToken","path":"/Users/alice/secret-other/foo.go"}`), nil, false)
	if s4.Kind != StepResearch || strings.Contains(s4.Label, "alice") {
		t.Fatalf("expected sanitized research step without username leak, got %+v", s4)
	}
}

func TestThreeLayerFlightRecorderAndLibraryRules(t *testing.T) {
	// 1. Single raw search ("Ich suche nach Zwiebeln") stays in Flight Recorder / Working Summary (never promoted).
	d0 := ShouldAutoPromoteWork([]string{"onions"}, nil, nil, "Looking up onions.", 1, false)
	if d0.Promote || d0.MemoryLayer >= LayerVerifiedLibrary {
		t.Fatalf("expected single raw search not to enter Library: %+v", d0)
	}

	// 2. Unresolved failing test MUST be marked `discarded` on Layer 2 and NEVER promoted, even with 4 research sources!
	dFail := ShouldAutoPromoteWork(
		[]string{"a.go", "b.go", "c.go", "d.go"},
		[]string{"a.go"},
		[]string{"go test ./... (fail)"},
		"Tried changing timeout to 5ms, still failing.",
		6,
		false,
	)
	if dFail.Promote || dFail.QualityTier != QualityDiscarded || dFail.MemoryLayer != LayerWorkingSummary {
		t.Fatalf("expected unresolved failure to stay Layer 2 discarded, got %+v", dFail)
	}
	if len(dFail.DiscardedAttempts) != 1 {
		t.Fatalf("expected 1 discarded attempt recorded, got %+v", dFail.DiscardedAttempts)
	}

	// 3. File edit + passing test promotes to Layer 3 `practical_verified`.
	d1 := ShouldAutoPromoteWork(
		[]string{"internal/auth/jwt.go", "internal/auth/jwt_test.go"},
		[]string{"internal/auth/jwt.go"},
		[]string{"go test ./internal/auth/... (pass)"},
		"Fixed clock-skew off-by-one in token expiry check.",
		6,
		false,
	)
	if !d1.Promote || d1.MemoryLayer != LayerVerifiedLibrary || d1.QualityTier != QualityPracticalVerified {
		t.Fatalf("expected Layer 3 practical_verified promotion, got %+v", d1)
	}

	// 4. Failing check -> passing check promotes to Layer 3 `practical_verified` AND keeps the failed attempt as discarded warning!
	d2 := ShouldAutoPromoteWork(
		[]string{"tests/test_sync.py"},
		[]string{"sync.py"},
		[]string{"pytest tests/test_sync.py (fail)", "pytest tests/test_sync.py (pass)"},
		"Resolved race condition after discarding naive sleep.",
		5,
		false,
	)
	if !d2.Promote || d2.QualityTier != QualityPracticalVerified || len(d2.DiscardedAttempts) != 1 {
		t.Fatalf("expected practical_verified with 1 preserved discarded dead-end, got %+v", d2)
	}

	// 5. Two independent sources ("Utah State University Extension" + "Cornell University") + verified synthesis -> `source_backed`.
	d3 := ShouldAutoPromoteWork(
		[]string{"Utah State University Extension", "Cornell University"},
		nil,
		nil,
		"Light triggers chlorophyll formation in outer onion layers; green sprouts are normal edible leaves.",
		3,
		false,
	)
	if !d3.Promote || d3.MemoryLayer != LayerVerifiedLibrary || d3.QualityTier != QualitySourceBacked {
		t.Fatalf("expected Layer 3 source_backed promotion for 2+ independent sources, got %+v", d3)
	}
}

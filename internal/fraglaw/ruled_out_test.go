package fraglaw

import (
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-memory/internal/ilang"
)

func TestRuledOutCanonicalFormatAndConfirmCompatibility(t *testing.T) {
	id, block, err := BuildRuledOutBlock(RuledOutInput{
		Rejected:   "Redis cache",
		Reason:     "broke billing (double charge|retry)",
		UseInstead: "SQLite WAL",
	}, true)
	if err != nil {
		t.Fatalf("BuildRuledOutBlock: %v", err)
	}
	if id != "redis-cache" || !strings.HasPrefix(block, "::EXCLUDE{redis-cache|") {
		t.Fatalf("unexpected id=%q block=%q", id, block)
	}
	card, ok := ParseRuledOutBlock(block)
	if !ok {
		t.Fatalf("ParseRuledOutBlock failed for %q", block)
	}
	if card.Rejected != "Redis cache" || card.UseInstead != "SQLite WAL" || !card.Confirmed {
		t.Fatalf("unexpected parsed card: %+v", card)
	}
	prom, pErr := ilang.PromoteExcludeToFact(block, id, "2026-12-24")
	if pErr != nil {
		t.Fatalf("PromoteExcludeToFact rejected canonical block: %v\nblock=%s", pErr, block)
	}
	if prom.OpenGap || prom.LeftValue != "SQLite WAL" {
		t.Fatalf("expected LeftValue='SQLite WAL' openGap=false, got %+v", prom)
	}
}

func TestRuledOutPreHookBudgetAndDriftReCheckFormatting(t *testing.T) {
	cards := []RuledOutCard{
		{Seq: 1, Rejected: "Redis cache", Reason: "broke billing", UseInstead: "SQLite", ReCheck: true},
		{Seq: 2, Rejected: "GraphQL gateway", Reason: "too slow for local hooks"},
		{Seq: 3, Rejected: "JWT cookies", Reason: "CORS failed on loopback"},
		{Seq: 4, Rejected: "Extra item", Reason: "should be capped at 3"},
	}
	lines := FormatRuledOutPreHookLines(cards, MaxRuledOutPreHookBytes)
	if len(lines) > MaxRuledOutPreHookCards {
		t.Fatalf("expected <= %d cards, got %d: %v", MaxRuledOutPreHookCards, len(lines), lines)
	}
	total := 0
	for _, ln := range lines {
		total += len(ln) + 2
	}
	if total > MaxRuledOutPreHookBytes {
		t.Fatalf("expected <= %d bytes, got %d: %v", MaxRuledOutPreHookBytes, total, lines)
	}
	if !strings.Contains(lines[0], "RE-CHECK #1") || !strings.Contains(lines[0], "cite old reason") {
		t.Fatalf("expected RE-CHECK warning, got %q", lines[0])
	}
}

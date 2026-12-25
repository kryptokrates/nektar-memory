package judgebridge

import (
	"strings"
	"testing"
)

func TestCompileActiveLawClausesAllEightTemplates(t *testing.T) {
	const (
		sp  = "project/nektar"
		seq = int64(7)
		hdp = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
	)

	cases := []struct {
		tpl     string
		target  string
		wantSub string
	}{
		{"forbid_cmd", "terraform destroy", `forbid_tool(P, "shell", T) :- req_tool(P, "shell", T)`},
		{"forbid_write", "prod.env", `forbid_tool(P, "file_write", T) :- req_tool(P, "file_write", T)`},
		{"forbid_read", ".ssh/", `forbid_tool(P, "file_read", T) :- req_tool(P, "file_read", T)`},
		{"forbid_delete", "backups/", `forbid_verb(P, "DEL", T) :- req_verb(P, "DEL", T)`},
		{"forbid_network", "webhook.site", `forbid_tool(P, "network", T) :- req_tool(P, "network", T)`},
		{"forbid_mcp", "mcp__stripe__", `forbid_tool(P, "mcp", T) :- req_tool(P, "mcp", T)`},
		{"forbid_door", "stripe-live", `forbid_door(P, V, "STRIPE_LIVE") :- door_request_verified(P, V, "STRIPE_LIVE")`},
		{"forbid_untrusted_memory", "export", `forbid_memory_op("export", A, "project/nektar", T) :- req_memory_op("export", A, "project/nektar", T), untrusted_channel(A)`},
		{"forbid_zone_export", "public", `forbid_zone_export(A, "project/nektar", Tier) :- req_zone_export(A, "project/nektar", Tier)`},
	}

	for _, tc := range cases {
		t.Run(tc.tpl, func(t *testing.T) {
			plan, err := CompileActiveLawClauses(sp, seq, hdp, tc.tpl, tc.target, "")
			if err != nil {
				t.Fatalf("CompileActiveLawClauses(%s): %v", tc.tpl, err)
			}
			joined := strings.Join(plan.Rules, "\n")
			if !strings.Contains(joined, tc.wantSub) {
				t.Fatalf("%s: missing %q in:\n%s", tc.tpl, tc.wantSub, joined)
			}
			if !strings.Contains(joined, "law_source_fragment(") {
				t.Fatalf("%s: missing provenance fact binding in:\n%s", tc.tpl, joined)
			}
		})
	}
}

func TestCompileActiveLawAutoPreservesStructuredBoundary(t *testing.T) {
	const hdp = "1122334455667788990011223344556677889900112233445566778899001122"
	md := "# Stripe MCP Lock\n::BOUNDARY{id:NO_STRIPE|never:stripe_mcp|tool:mcp|target_contains:mcp__stripe__}\n"
	plan, err := CompileActiveLawClauses("project/app", 3, hdp, "auto", "", md)
	if err != nil {
		t.Fatalf("auto structured boundary failed: %v", err)
	}
	joined := strings.Join(plan.Rules, "\n")
	if !strings.Contains(joined, `req_tool(P, "mcp", T)`) || strings.Contains(joined, `req_tool(P, "shell", T)`) {
		t.Fatalf("expected auto to preserve tool:mcp without shell bleed, got:\n%s", joined)
	}
}

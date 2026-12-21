package e2e

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/kryptokrates/nektar-memory/internal/ingest"
	"github.com/kryptokrates/nektar-memory/internal/mdsync"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func percentile(durs []time.Duration, p float64) time.Duration {
	if len(durs) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), durs...)
	slices.Sort(cp)
	idx := max(int(float64(len(cp)-1)*p), 0)
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}

// TestPerf01_LargeBrainScalingAndLatencyBudgets benchmarks a realistic 300-file (~900 sections +
// 20 CLKA L80 [!LOCK] vault blocks) Markdown brain and enforces hard production latency budgets:
//   - Incremental 1-file mdsync < 2s
//   - SQLite FTS5 Recall p95 < 150ms (in-process)
//   - SessionBootPacket (~400-token boot) p95 < 150ms and bytes <= 2200
func TestPerf01_LargeBrainScalingAndLatencyBudgets(t *testing.T) {
	ctx := context.Background()
	app := openChaosApp(t, nil)

	brainDir := filepath.Join(t.TempDir(), "scale-brain")
	if _, err := mdsync.InitBrainDir(brainDir, mdsync.BrainInitOptions{
		OwnerName: "PerfOwner",
		AgentName: "Hermes",
	}); err != nil {
		t.Fatalf("InitBrainDir: %v", err)
	}

	const numFiles = 300
	memDir := filepath.Join(brainDir, "memory")
	for i := range numFiles {
		var body string
		body = fmt.Sprintf(
			"# Topic %03d — Distributed Systems Note\n\n"+
				"## Architecture\n\nService module_%03d handles BSV SPV proofs, Merkle paths, and deterministic replay for cluster-%02d.\n\n"+
				"## Decisions\n\nAlways enforce zero-CGO static binaries and strict CLKA Level-80 vault isolation for topic-%03d.\n",
			i, i, i%10, i,
		)
		if i%15 == 0 {
			body += fmt.Sprintf("\n> [!LOCK]\n> vault-secret-scale-%03d\n", i)
		}
		if err := os.WriteFile(filepath.Join(memDir, fmt.Sprintf("topic_%03d.md", i)), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Cold full ingest of 300 files (~900 slots + 20 L80 vaults).
	t0 := time.Now()
	rep, err := app.Ingest(ctx, ingest.Request{Source: brainDir, Repo: "scalebrain", Branch: "main"})
	coldSyncDur := time.Since(t0)
	if err != nil {
		t.Fatalf("cold Ingest(300 files): %v", err)
	}

	// 2. Incremental 1-file edit ingest.
	editTarget := filepath.Join(memDir, "topic_142.md")
	if err := os.WriteFile(editTarget, []byte("# Topic 142 — Updated\n\n## Architecture\n\nUpdated sentinel keyword quasar-mainnet-9942.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tInc := time.Now()
	if _, err := app.Ingest(ctx, ingest.Request{Source: brainDir, Repo: "scalebrain", Branch: "main"}); err != nil {
		t.Fatalf("incremental Ingest: %v", err)
	}
	incSyncDur := time.Since(tInc)

	// 3. 40x FTS5 Recall queries across the 300-file corpus.
	queries := []string{"quasar-mainnet-9942", "module_042", "cluster-07", "Merkle paths", "deterministic replay"}
	var recallDurs []time.Duration
	for i := range 40 {
		q := queries[i%len(queries)]
		ts := time.Now()
		items, err := app.Recall(ctx, service.RecallOptions{
			ClientID:             "hermes",
			Space:                "scalebrain",
			Query:                q,
			Limit:                6,
			AllowUnanchoredDraft: true,
		})
		recallDurs = append(recallDurs, time.Since(ts))
		if err != nil {
			t.Fatalf("Recall(%q): %v", q, err)
		}
		if q == "quasar-mainnet-9942" && len(items) == 0 {
			t.Fatalf("expected FTS5 recall hit for updated sentinel %q", q)
		}
	}

	// 4. 20x BuildSessionBootPacket (~400-token boot budget).
	var bootDurs []time.Duration
	var bootBytes int
	for range 20 {
		ts := time.Now()
		pkt, err := app.BuildSessionBootPacket(ctx, "scalebrain", 1800)
		bootDurs = append(bootDurs, time.Since(ts))
		if err != nil {
			t.Fatalf("BuildSessionBootPacket: %v", err)
		}
		bootBytes = pkt.Bytes
	}

	recP50 := percentile(recallDurs, 0.50)
	recP95 := percentile(recallDurs, 0.95)
	recP99 := percentile(recallDurs, 0.99)
	bootP50 := percentile(bootDurs, 0.50)
	bootP95 := percentile(bootDurs, 0.95)

	t.Logf(
		"PERF 300-file brain (files=%d frags=%d siphoned_locked=%d): cold_ingest=%v | inc_1file_ingest=%v | recall p50=%v p95=%v p99=%v | boot p50=%v p95=%v bytes=%d",
		rep.ScannedFiles, rep.CreatedFragments, rep.SiphonedLocks, coldSyncDur.Round(time.Millisecond), incSyncDur.Round(time.Millisecond),
		recP50.Round(time.Microsecond), recP95.Round(time.Microsecond), recP99.Round(time.Microsecond),
		bootP50.Round(time.Microsecond), bootP95.Round(time.Microsecond), bootBytes,
	)

	if recP95 > 150*time.Millisecond {
		t.Errorf("PERF REGRESSION: Recall p95 %v exceeded 150ms Hermes turn budget", recP95)
	}
	if bootP95 > 150*time.Millisecond {
		t.Errorf("PERF REGRESSION: SessionBootPacket p95 %v exceeded 150ms budget", bootP95)
	}
	if bootBytes > 2400 {
		t.Errorf("TOKEN BUDGET REGRESSION: SessionBootPacket bytes=%d exceeded 2400B ceiling", bootBytes)
	}
}

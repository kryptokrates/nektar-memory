package memindex

import (
	"context"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/store"
)

func TestEverydayConceptClustersAndCamelCaseIdentifierFTS(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	idx, err := New(db)
	if err != nil {
		t.Fatalf("memindex.New: %v", err)
	}

	const space = "everyday-brain"
	corpus := []struct {
		seq   int64
		level int
		path  string
		body  string
	}{
		{1, 25, "soul/writing.md", "Keep outbound newsletters and blog prose blunt, brief, and free of corporate jargon."},
		{2, 25, "decisions/cgo.md", "ADR-04 rationale: chose pure Go over SQLite C bindings so cross-compilation never breaks."},
		{3, 25, "team/roster.md", "Elena leads enterprise stakeholder onboarding and serves as primary partner point-of-contact."},
		{4, 25, "calendar/q2.md", "Target milestone for the public v1 release is due before the end of next sprint."},
		{5, 25, "ops/recovery.md", "During a sev1 database disaster, follow the encrypted `.nktbak` backup restore playbook."},
		{6, 25, "env/workstation.md", "Configured zsh dotfiles and Obsidian vim keybindings on the new macOS workstation."},
		{7, 25, "ux/interviews.md", "Early user interviews flagged onboarding friction on the website install card."},
		{8, 25, "code/auth.md", "Fixed clock-skew validation inside VerifySessionCookie during token rotation."},
		{9, 80, "vault/secret.md", "Locked Vault [!LOCK] executive salary payroll contract numbers and private travel passport."},
	}
	for _, n := range corpus {
		if err := idx.IndexFragment(ctx, space, n.seq, n.level, n.path, n.body); err != nil {
			t.Fatalf("IndexFragment(%d): %v", n.seq, err)
		}
	}

	queries := []struct {
		name    string
		query   string
		wantSeq int64
	}{
		{"writing_tone", "what tone and voice do I prefer for emails and copywriting?", 1},
		{"product_decision", "why did we decide on our build strategy tradeoff?", 2},
		{"people_ownership", "who is the owner responsible for partner contacts?", 3},
		{"schedule_deadline", "when is our launch deadline scheduled on the timeline?", 4},
		{"ops_runbook", "what is our outage incident recovery checklist?", 5},
		{"device_setup", "how is my mac laptop terminal and editor plugin set up?", 6},
		{"customer_ux", "what complaints or confusing pain points came from user feedback?", 7},
		{"camelcase_fts", "session cookie clock skew", 8},
	}

	for _, tc := range queries {
		hits, sErr := idx.SearchHybridRRF(ctx, HybridQuery{
			Query: tc.query,
			Shard: space,
			Limit: 5,
		})
		if sErr != nil {
			t.Fatalf("%s: SearchHybridRRF: %v", tc.name, sErr)
		}
		found := false
		for _, h := range hits {
			if h.Seq == 9 {
				t.Fatalf("%s: leaked Level-80 Locked Vault note #9!", tc.name)
			}
			if h.Seq == tc.wantSeq {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: expected seq %d in top-5 for %q, got %+v", tc.name, tc.wantSeq, tc.query, hits)
		}
	}
}

func TestPermanentVaultAuditLogAndRepeatDiskUnlockCounter(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	idx, err := New(db)
	if err != nil {
		t.Fatalf("memindex.New: %v", err)
	}

	if err := idx.RecordVaultAudit(ctx, VaultAuditEntry{
		Event:       "door_sealed",
		Actor:       "owner",
		Space:       "brain",
		Target:      "bsecret://brain/STRIPE_KEY",
		Outcome:     "ok",
		Fingerprint: "a1b2c3d4e5f6",
	}); err != nil {
		t.Fatalf("RecordVaultAudit: %v", err)
	}
	c1, err := idx.IncrementDiskUnlockCount(ctx, "brain", 7)
	if err != nil || c1 != 1 {
		t.Fatalf("expected count=1, got %d err=%v", c1, err)
	}
	c2, err := idx.IncrementDiskUnlockCount(ctx, "brain", 7)
	if err != nil || c2 != 2 {
		t.Fatalf("expected count=2, got %d err=%v", c2, err)
	}
	entries, err := idx.ListVaultAudit(ctx, "brain", 10)
	if err != nil || len(entries) != 1 || !strings.Contains(entries[0].Target, "bsecret://brain/STRIPE_KEY") {
		t.Fatalf("unexpected vault audit entries: %+v err=%v", entries, err)
	}
}

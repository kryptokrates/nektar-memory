package mdsync

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitBrainDir_V34RulesAndHygieneCheck(t *testing.T) {
	dir := t.TempDir()
	if _, err := InitBrainDir(dir, BrainInitOptions{
		OwnerName: "Owner",
		AgentName: "Agent",
		Project:   "hygiene-test",
		Date:      "2026-12-14",
	}); err != nil {
		t.Fatalf("InitBrainDir: %v", err)
	}
	brainBytes, err := os.ReadFile(filepath.Join(dir, BrainEntryPath))
	if err != nil {
		t.Fatal(err)
	}
	brainText := string(brainBytes)
	if !strings.Contains(brainText, "local_first:") || !strings.Contains(brainText, "no_second_copy:") {
		t.Fatalf("expected BRAIN.md template to include v3.4 local_first and no_second_copy rules:\n%s", brainText)
	}

	// Write an expired tentative fact -> non-strict CheckBrainDir stays OK=true with Hygiene.Decays populated;
	// strict CheckBrainDirExt returns OK=false.
	memNote := "---\ntype: project\n---\n::FACT{key:old_guess|value:x|why:old_guess|conf:tentative|by:agent_inferred|last:2026-01-01}\n"
	if err := os.WriteFile(filepath.Join(dir, "memory", "topic.md"), []byte(memNote), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := CheckBrainDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK || rep.Hygiene == nil || len(rep.Hygiene.Decays) != 1 {
		t.Fatalf("expected non-strict CheckBrainDir OK=true with 1 decay advisory, got %+v (hygiene=%+v)", rep, rep.Hygiene)
	}
	strictRep, err := CheckBrainDirExt(dir, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strictRep.OK {
		t.Fatalf("expected strict CheckBrainDirExt to fail when decay findings exist")
	}
}

func TestCheckGitSyncGap_ReportsRemoteAheadWithoutMutatingLocal(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}
	ctx := context.Background()
	tmp := t.TempDir()
	bareDir := filepath.Join(tmp, "remote.git")
	cloneA := filepath.Join(tmp, "cloneA")
	cloneB := filepath.Join(tmp, "cloneB")

	mustGit := func(cwd string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", cwd}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	if err := os.MkdirAll(bareDir, 0o700); err != nil {
		t.Fatal(err)
	}
	mustGit(bareDir, "init", "--bare", "-b", "main")
	mustGit(tmp, "clone", bareDir, cloneA)
	if err := os.WriteFile(filepath.Join(cloneA, "BRAIN.md"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustGit(cloneA, "add", "BRAIN.md")
	mustGit(cloneA, "commit", "-m", "init")
	mustGit(cloneA, "push", "-u", "origin", "main")

	mustGit(tmp, "clone", bareDir, cloneB)
	if err := os.WriteFile(filepath.Join(cloneB, "BRAIN.md"), []byte("v2-from-remote\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustGit(cloneB, "add", "BRAIN.md")
	mustGit(cloneB, "commit", "-m", "remote advance")
	mustGit(cloneB, "push", "origin", "main")

	gap, err := CheckGitSyncGap(ctx, cloneA, "origin", true)
	if err != nil {
		t.Fatal(err)
	}
	if gap.Status != "remote_ahead" || gap.Behind != 1 || gap.Ahead != 0 {
		t.Fatalf("expected remote_ahead (behind=1), got %+v", gap)
	}
	// Verify local working tree in cloneA was NOT overwritten!
	localContent, _ := os.ReadFile(filepath.Join(cloneA, "BRAIN.md"))
	if string(localContent) != "v1\n" {
		t.Fatalf("CheckGitSyncGap mutated local working copy: %q", string(localContent))
	}
}

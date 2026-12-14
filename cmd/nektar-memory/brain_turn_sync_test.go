package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBrainTurnSyncMasksAPIKeysInDiskLog(t *testing.T) {
	tmp := t.TempDir()
	brainDir := filepath.Join(tmp, "brain")
	dataDir := filepath.Join(tmp, "data")
	if err := os.MkdirAll(brainDir, 0o700); err != nil {
		t.Fatalf("mkdir brain: %v", err)
	}
	secret := "sk-ant-api03-TESTFAKEKEY999888777666555444333222111"
	err := cmdBrainTurnSync([]string{
		"-memory-net",
		"-data-dir", dataDir,
		"-dir", brainDir,
		"-space", "test-brain",
		"-role", "owner",
		"-kind", "turn",
		"-text", "Remember that Release Gate uses key " + secret + " and prefers blue-green deploys.",
	})
	if err != nil {
		t.Fatalf("cmdBrainTurnSync: %v", err)
	}
	logs, err := filepath.Glob(filepath.Join(brainDir, "log", "*.md"))
	if err != nil || len(logs) == 0 {
		t.Fatalf("expected daily log file, got %v (err=%v)", logs, err)
	}
	raw, err := os.ReadFile(logs[0])
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	got := string(raw)
	if strings.Contains(got, secret) {
		t.Fatalf("SECURITY BREACH: raw API key leaked into disk log:\n%s", got)
	}
	if !strings.Contains(got, "{{UNHARVESTED ANTHROPIC_API_KEY ") {
		t.Fatalf("expected {{UNHARVESTED ANTHROPIC_API_KEY ...}} placeholder in disk log, got:\n%s", got)
	}
	if !strings.Contains(got, "blue-green deploys") {
		t.Fatalf("expected non-secret text preserved in disk log, got:\n%s", got)
	}
}

func TestVerifyReturnsErrorOnInvalidArchive(t *testing.T) {
	tmp := t.TempDir()
	badZip := filepath.Join(tmp, "bad.zip")
	if err := os.WriteFile(badZip, []byte("not-a-valid-zip"), 0o600); err != nil {
		t.Fatalf("write bad.zip: %v", err)
	}
	err := cmdVerify([]string{"-memory-net", "-data-dir", filepath.Join(tmp, "data"), badZip})
	if err == nil {
		t.Fatalf("expected non-zero error from cmdVerify on invalid archive, got nil")
	}
}

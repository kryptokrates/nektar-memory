package hooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/kryptokrates/nektar-core/sysutil"
	"github.com/kryptokrates/nektar-memory/internal/extract"
	"github.com/sergi/go-diff/diffmatchpatch"
)

const (
	maxHookFileReadBytes = 256 << 10 // 256 KiB cap for hook file diff reads
	maxDiffPayloadBytes  = 64 << 10  // 64 KiB cap per unified diff payload
)

// ReadWorkspaceFileSafe reads targetPath strictly inside repoDir using Go's kernel-enforced os.OpenRoot,
// rejecting `..` traversal and symlinks pointing outside repoDir.
func ReadWorkspaceFileSafe(repoDir, targetPath string, maxBytes int64) (relSlash string, data []byte, err error) {
	repoDir = strings.TrimSpace(repoDir)
	targetPath = strings.TrimSpace(targetPath)
	if repoDir == "" || targetPath == "" {
		return "", nil, errors.New("hooks: repoDir and targetPath required")
	}
	if maxBytes <= 0 {
		maxBytes = maxHookFileReadBytes
	}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return "", nil, err
	}
	var rel string
	if filepath.IsAbs(targetPath) {
		absTarget, aErr := filepath.Abs(targetPath)
		if aErr != nil {
			return "", nil, aErr
		}
		rel, err = filepath.Rel(absRepo, absTarget)
		if err != nil {
			return "", nil, err
		}
	} else {
		rel = filepath.Clean(targetPath)
	}
	if rel == "." || rel == "" || strings.HasPrefix(rel, "..") {
		return "", nil, errors.New("hooks: path escapes workspace root")
	}

	root, err := os.OpenRoot(absRepo)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = root.Close() }()

	f, err := root.Open(rel)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = f.Close() }()

	buf, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", nil, err
	}
	if int64(len(buf)) > maxBytes {
		buf = buf[:maxBytes]
	}
	return filepath.ToSlash(rel), buf, nil
}

// RenderUnifiedLineDiff produces a compact unified-style line diff using sergi/go-diff.
func RenderUnifiedLineDiff(relPath, before, after string) []byte {
	if before == after {
		return nil
	}
	dmp := diffmatchpatch.New()
	a, b, lineArray := dmp.DiffLinesToChars(before, after)
	diffs := dmp.DiffMain(a, b, false)
	diffs = dmp.DiffCharsToLines(diffs, lineArray)

	var sb strings.Builder
	fmt.Fprintf(&sb, "--- a/%s\n+++ b/%s\n", relPath, relPath)
	for _, d := range diffs {
		if sb.Len() >= maxDiffPayloadBytes {
			sb.WriteString("... [diff truncated]\n")
			break
		}
		switch d.Type {
		case diffmatchpatch.DiffDelete:
			writePrefixedLines(&sb, '-', d.Text)
		case diffmatchpatch.DiffInsert:
			writePrefixedLines(&sb, '+', d.Text)
		case diffmatchpatch.DiffEqual:
			writeContextEdgeLines(&sb, d.Text)
		}
	}
	out := sb.String()
	if len(out) > maxDiffPayloadBytes {
		out = out[:maxDiffPayloadBytes]
	}
	return []byte(out)
}

func writePrefixedLines(sb *strings.Builder, prefix byte, block string) {
	lines := strings.SplitSeq(strings.TrimSuffix(block, "\n"), "\n")
	for l := range lines {
		sb.WriteByte(prefix)
		sb.WriteString(l)
		sb.WriteByte('\n')
	}
}

func writeContextEdgeLines(sb *strings.Builder, block string) {
	lines := strings.Split(strings.TrimSuffix(block, "\n"), "\n")
	if len(lines) <= 4 {
		for _, l := range lines {
			sb.WriteByte(' ')
			sb.WriteString(l)
			sb.WriteByte('\n')
		}
		return
	}
	for _, l := range lines[:2] {
		sb.WriteByte(' ')
		sb.WriteString(l)
		sb.WriteByte('\n')
	}
	sb.WriteString(" @@ ... @@\n")
	for _, l := range lines[len(lines)-2:] {
		sb.WriteByte(' ')
		sb.WriteString(l)
		sb.WriteByte('\n')
	}
}

type commonEditInput struct {
	FilePath   string                   `json:"file_path"`
	Path       string                   `json:"path"`
	TargetFile string                   `json:"target_file"`
	OldString  string                   `json:"old_string"`
	NewString  string                   `json:"new_string"`
	OldStr     string                   `json:"old_str"`
	NewStr     string                   `json:"new_str"`
	Target     string                   `json:"Target"`
	Replace    string                   `json:"Replacement"`
	Content    string                   `json:"content"`
	FileText   string                   `json:"file_text"`
	Command    extract.FlexShellCommand `json:"command"`
}

// SummarizeAndDiffToolPost extracts a concise human summary and unified diff / bounded output payload
// for a completed tool invocation.
func SummarizeAndDiffToolPost(toolName string, toolInput, toolOutput json.RawMessage, repoDir string) (summary string, payload []byte) {
	var in commonEditInput
	_ = json.Unmarshal(toolInput, &in)

	target := firstNonEmptyStr(in.FilePath, in.Path, in.TargetFile)
	oldText := firstNonEmptyStr(in.OldString, in.OldStr, in.Target)
	newText := firstNonEmptyStr(in.NewString, in.NewStr, in.Replace, in.Content, in.FileText)

	relLabel := target
	if repoDir != "" && target != "" {
		if rel, diskBytes, err := ReadWorkspaceFileSafe(repoDir, target, maxHookFileReadBytes); err == nil {
			relLabel = rel
			if newText == "" && utf8.Valid(diskBytes) {
				newText = string(diskBytes)
			}
		}
	}
	if relLabel != "" && (oldText != "" || newText != "") {
		diff := RenderUnifiedLineDiff(filepath.ToSlash(relLabel), oldText, newText)
		return fmt.Sprintf("%s %s", toolName, filepath.ToSlash(relLabel)), diff
	}
	if cmdStr := string(in.Command); cmdStr != "" {
		cmdShort := strings.Join(strings.Fields(cmdStr), " ")
		if len(cmdShort) > 120 {
			cmdShort = cmdShort[:117] + "..."
		}
		outBytes := bytes.TrimSpace(toolOutput)
		if len(outBytes) > maxDiffPayloadBytes {
			outBytes = outBytes[:maxDiffPayloadBytes]
		}
		return fmt.Sprintf("%s: %s", toolName, cmdShort), outBytes
	}
	outBytes := bytes.TrimSpace(toolOutput)
	if len(outBytes) > maxDiffPayloadBytes {
		outBytes = outBytes[:maxDiffPayloadBytes]
	}
	if relLabel != "" {
		return fmt.Sprintf("%s %s", toolName, filepath.ToSlash(relLabel)), outBytes
	}
	return toolName, outBytes
}

func firstNonEmptyStr(vals ...string) string {
	return sysutil.FirstNonEmpty(vals...)
}

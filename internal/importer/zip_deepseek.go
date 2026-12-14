package importer

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"sort"
	"strings"

	memory "github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/extract"
)

const deepSeekExportFormatVersion = 3

type deepSeekManifest struct {
	ExportFormatVersion int `json:"export_format_version"`
}

type deepSeekFragment struct {
	Type    string `json:"type"`
	Content string `json:"content"`
}

type deepSeekMessage struct {
	ID        int                `json:"id"`
	ParentID  *int               `json:"parent_id"`
	Role      string             `json:"role"`
	Fragments []deepSeekFragment `json:"fragments"`
}

type deepSeekSession struct {
	ID               string            `json:"id"`
	Title            string            `json:"title"`
	CurrentMessageID *int              `json:"current_message_id"`
	Messages         []deepSeekMessage `json:"messages"`
}

// reconstructActiveDeepSeekBranch walks `current_message_id` parent pointers back to the root,
// returning ONLY user turns on the kept branch (ignoring edited-away branches and assistant replies,
// matching Mem-Forever v3.3.0).
func reconstructActiveDeepSeekBranch(sess deepSeekSession) []string {
	if len(sess.Messages) == 0 {
		return nil
	}
	byID := make(map[int]deepSeekMessage, len(sess.Messages))
	maxID := 0
	for _, m := range sess.Messages {
		byID[m.ID] = m
		if m.ID > maxID {
			maxID = m.ID
		}
	}
	curID := maxID
	if sess.CurrentMessageID != nil {
		if _, ok := byID[*sess.CurrentMessageID]; ok {
			curID = *sess.CurrentMessageID
		}
	}
	visited := make(map[int]bool, len(byID))
	var rev []deepSeekMessage
	for {
		msg, ok := byID[curID]
		if !ok || visited[curID] {
			break
		}
		visited[curID] = true
		rev = append(rev, msg)
		if msg.ParentID == nil {
			break
		}
		curID = *msg.ParentID
	}
	slices.Reverse(rev)

	var userTurns []string
	for _, msg := range rev {
		if !strings.EqualFold(strings.TrimSpace(msg.Role), "USER") {
			continue
		}
		var parts []string
		for _, frag := range msg.Fragments {
			if strings.EqualFold(strings.TrimSpace(frag.Type), "REQUEST") && strings.TrimSpace(frag.Content) != "" {
				parts = append(parts, strings.TrimSpace(frag.Content))
			}
		}
		if len(parts) > 0 {
			userTurns = append(userTurns, strings.Join(parts, "\n"))
		}
	}
	return userTurns
}

// ParseDeepSeekZIP reads a DeepSeek official data export (`deepseek_data-*.zip`, format v3),
// extracting deterministic human directives exclusively from the kept `current_message_id` branch's USER turns.
func ParseDeepSeekZIP(zr *zip.Reader) ([]CandidateNote, []string, error) {
	if zr == nil {
		return nil, nil, errors.New("importer: nil zip reader")
	}
	var manifestFound bool
	var sessionFiles []*zip.File

	for _, zf := range zr.File {
		if _, ok := safeZIPBaseName(zf.Name); !ok {
			return nil, nil, fmt.Errorf("importer: unsafe zip path %q rejected", zf.Name)
		}
		norm := path.Clean(strings.ReplaceAll(strings.TrimSpace(zf.Name), "\\", "/"))
		low := strings.ToLower(norm)
		switch {
		case low == "manifest.json":
			rc, err := openBoundedZIPMember(zf)
			if err != nil {
				return nil, nil, err
			}
			raw, rErr := io.ReadAll(rc)
			_ = rc.Close()
			if rErr != nil {
				return nil, nil, rErr
			}
			var man deepSeekManifest
			if err := json.Unmarshal(raw, &man); err != nil {
				return nil, nil, fmt.Errorf("importer: parse DeepSeek manifest.json: %w", err)
			}
			if man.ExportFormatVersion != deepSeekExportFormatVersion {
				return nil, nil, fmt.Errorf("importer: unsupported DeepSeek export_format_version %d (expected %d)",
					man.ExportFormatVersion, deepSeekExportFormatVersion)
			}
			manifestFound = true
		case strings.HasPrefix(low, "chat_sessions/") && strings.HasSuffix(low, ".json") && path.Dir(low) == "chat_sessions":
			sessionFiles = append(sessionFiles, zf)
		}
	}
	if !manifestFound {
		return nil, nil, errors.New("importer: DeepSeek export missing manifest.json")
	}
	sort.Slice(sessionFiles, func(i, j int) bool { return sessionFiles[i].Name < sessionFiles[j].Name })

	var notes []CandidateNote
	var sources []string
	for _, zf := range sessionFiles {
		rc, err := openBoundedZIPMember(zf)
		if err != nil {
			return nil, nil, err
		}
		var sess deepSeekSession
		dErr := json.NewDecoder(rc).Decode(&sess)
		_ = rc.Close()
		if dErr != nil {
			continue
		}
		turns := reconstructActiveDeepSeekBranch(sess)
		if len(turns) == 0 {
			continue
		}
		sources = append(sources, path.Clean(strings.ReplaceAll(zf.Name, "\\", "/")))
		for _, d := range extract.ExtractDirectives(strings.Join(turns, "\n"), memory.PersonalSpace) {
			if c, ok := NormalizeCandidate(CandidateNote{
				Space:     d.Space,
				Text:      d.Text,
				Class:     d.Class,
				Level:     d.Level,
				Locked:    d.Locked,
				HasSecret: d.HasSecret,
				Source:    "import:deepseek-chat",
			}); ok {
				notes = append(notes, c)
			}
		}
	}
	return notes, sources, nil
}

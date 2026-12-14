package ilang

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
)

//go:embed canon/*
var canonFS embed.FS

// CanonFileMeta describes one SHA-256 pinned MIT canon file embedded in this binary.
type CanonFileMeta struct {
	SHA256     string `json:"sha256"`
	Bytes      int    `json:"bytes"`
	Repo       string `json:"repo"`
	Commit     string `json:"commit"`
	SourcePath string `json:"sourcePath"`
}

// CanonManifest records pinned upstream MIT commit hashes and SHA-256 digests.
type CanonManifest struct {
	Schema     string                   `json:"schema"`
	License    string                   `json:"license"`
	SpecCommit string                   `json:"specCommit"`
	DictCommit string                   `json:"dictCommit"`
	Files      map[string]CanonFileMeta `json:"files"`
}

// DictEntry represents one lexical entry from MIT ilang-dict (verb, modifier, entity, etc.).
type DictEntry struct {
	Type     string `json:"type"`
	Name     string `json:"name"`
	Alias    string `json:"alias,omitempty"`
	Word     string `json:"word,omitempty"`
	Category string `json:"category,omitempty"`
	Meaning  string `json:"meaning"`
	Values   string `json:"values,omitempty"`
}

// CanonDocument pairs an embedded MIT canon document with its verified SHA-256 digest and source metadata.
type CanonDocument struct {
	Name       string `json:"name"`
	SHA256     string `json:"sha256"`
	Bytes      int    `json:"bytes"`
	SpecCommit string `json:"specCommit"`
	Version    string `json:"version,omitempty"`
	License    string `json:"license"`
	Content    string `json:"content"`
}

type upstreamManifest struct {
	Version string `json:"version"`
	Bundles map[string]struct {
		SHA256 string `json:"sha256"`
		Bytes  int    `json:"bytes"`
	} `json:"bundles"`
}

var (
	canonOnce     sync.Once
	canonManifest CanonManifest
	canonUpstream upstreamManifest
	canonDict     []DictEntry
	canonVerbs    map[string]DictEntry
	canonMods     map[string]DictEntry
	canonEntities map[string]DictEntry
	canonErr      error
)

func initCanon() {
	canonOnce.Do(func() {
		rawManifest, err := canonFS.ReadFile("canon/manifest.json")
		if err != nil {
			canonErr = fmt.Errorf("ilang: read embedded manifest.json: %w", err)
			return
		}
		rawManifest = bytes.TrimPrefix(rawManifest, []byte{0xEF, 0xBB, 0xBF})
		if err := json.Unmarshal(rawManifest, &canonManifest); err != nil {
			canonErr = fmt.Errorf("ilang: parse embedded manifest.json: %w", err)
			return
		}
		if len(canonManifest.Files) == 0 {
			canonErr = errors.New("ilang: embedded manifest.json lists zero files")
			return
		}
		for name, meta := range canonManifest.Files {
			data, rErr := canonFS.ReadFile("canon/" + name)
			if rErr != nil {
				canonErr = fmt.Errorf("ilang: missing pinned canon file %q: %w", name, rErr)
				return
			}
			sum := sha256.Sum256(data)
			got := hex.EncodeToString(sum[:])
			if !strings.EqualFold(got, meta.SHA256) {
				canonErr = fmt.Errorf("ilang: SHA-256 mismatch for %q: got %s, want %s", name, got, meta.SHA256)
				return
			}
		}
		if rawUp, uErr := canonFS.ReadFile("canon/upstream-manifest.json"); uErr == nil {
			_ = json.Unmarshal(bytes.TrimPrefix(rawUp, []byte{0xEF, 0xBB, 0xBF}), &canonUpstream)
			// Cross-check ilang-latest.md and ilang-full.md against upstream canon manifest too!
			if coreB, ok := canonUpstream.Bundles["core"]; ok && coreB.SHA256 != "" {
				if !strings.EqualFold(canonManifest.Files["ilang-latest.md"].SHA256, coreB.SHA256) {
					canonErr = fmt.Errorf("ilang: ilang-latest.md diverges from upstream-manifest.json core pin")
					return
				}
			}
			if fullB, ok := canonUpstream.Bundles["full"]; ok && fullB.SHA256 != "" {
				if !strings.EqualFold(canonManifest.Files["ilang-full.md"].SHA256, fullB.SHA256) {
					canonErr = fmt.Errorf("ilang: ilang-full.md diverges from upstream-manifest.json full pin")
					return
				}
			}
		}
		if err := loadDictCSV(); err != nil {
			canonErr = err
			return
		}
	})
}

func loadDictCSV() error {
	raw, err := canonFS.ReadFile("canon/dict.csv")
	if err != nil {
		return fmt.Errorf("ilang: read dict.csv: %w", err)
	}
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})))
	header, err := r.Read()
	if err != nil {
		return fmt.Errorf("ilang: read dict.csv header: %w", err)
	}
	colIdx := make(map[string]int, len(header))
	for i, h := range header {
		colIdx[strings.ToLower(strings.TrimSpace(h))] = i
	}
	getCol := func(row []string, name string) string {
		idx, ok := colIdx[name]
		if !ok || idx >= len(row) {
			return ""
		}
		return strings.TrimSpace(row[idx])
	}
	canonVerbs = make(map[string]DictEntry)
	canonMods = make(map[string]DictEntry)
	canonEntities = make(map[string]DictEntry)
	for {
		row, rErr := r.Read()
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			return fmt.Errorf("ilang: parse dict.csv: %w", rErr)
		}
		e := DictEntry{
			Type:     strings.ToLower(getCol(row, "type")),
			Name:     getCol(row, "name"),
			Alias:    getCol(row, "alias"),
			Word:     getCol(row, "word"),
			Category: getCol(row, "category"),
			Meaning:  getCol(row, "meaning"),
			Values:   getCol(row, "values"),
		}
		if e.Name == "" {
			continue
		}
		canonDict = append(canonDict, e)
		switch e.Type {
		case "verb":
			canonVerbs[strings.ToUpper(e.Name)] = e
			if e.Word != "" {
				canonVerbs[strings.ToUpper(e.Word)] = e
			}
			if e.Alias != "" {
				canonVerbs[e.Alias] = e
			}
		case "modifier", "mod", "media_modifier":
			canonMods[strings.ToLower(e.Name)] = e
		case "entity":
			canonEntities[strings.ToUpper(e.Name)] = e
		}
	}
	return nil
}

// VerifyCanonIntegrity checks every embedded MIT canon file against its pinned SHA-256 digest.
func VerifyCanonIntegrity() (*CanonManifest, error) {
	initCanon()
	if canonErr != nil {
		return nil, canonErr
	}
	cp := canonManifest
	return &cp, nil
}

func loadDoc(fileName string) (*CanonDocument, error) {
	initCanon()
	if canonErr != nil {
		return nil, canonErr
	}
	meta, ok := canonManifest.Files[fileName]
	if !ok {
		return nil, fmt.Errorf("ilang: unknown canon file %q", fileName)
	}
	raw, err := canonFS.ReadFile("canon/" + fileName)
	if err != nil {
		return nil, err
	}
	return &CanonDocument{
		Name:       fileName,
		SHA256:     meta.SHA256,
		Bytes:      len(raw),
		SpecCommit: canonManifest.SpecCommit,
		Version:    canonUpstream.Version,
		License:    canonManifest.License,
		Content:    string(raw),
	}, nil
}

// Runtime returns the SHA-256-verified offline iLang runtime bundle (ilang-latest.md).
func Runtime() (*CanonDocument, error) { return loadDoc("ilang-latest.md") }

// Full returns the SHA-256-verified offline full iLang specification (ilang-full.md).
func Full() (*CanonDocument, error) { return loadDoc("ilang-full.md") }

// Soul returns the SHA-256-verified MIT SOUL default persona (SOUL.ilang.md).
func Soul() (*CanonDocument, error) { return loadDoc("SOUL.ilang.md") }

// SourceBook returns the SHA-256-verified MIT Source Book template (SOURCE-BOOK.ilang.md).
func SourceBook() (*CanonDocument, error) { return loadDoc("SOURCE-BOOK.ilang.md") }

// FullSection extracts matching markdown sections from ilang-full.md (or returns the full document when query is empty).
func FullSection(query string) (*CanonDocument, error) {
	doc, err := Full()
	if err != nil {
		return nil, err
	}
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return doc, nil
	}
	lines := strings.Split(doc.Content, "\n")
	var matched []string
	var curHeader string
	var curBuf []string
	flush := func() {
		if len(curBuf) == 0 {
			return
		}
		sec := strings.Join(curBuf, "\n")
		if strings.Contains(strings.ToLower(curHeader), q) || strings.Contains(strings.ToLower(sec), q) {
			matched = append(matched, sec)
		}
	}
	for _, line := range lines {
		if strings.HasPrefix(line, "# ") || strings.HasPrefix(line, "## ") || strings.HasPrefix(line, "### ") {
			flush()
			curHeader = line
			curBuf = []string{line}
			continue
		}
		curBuf = append(curBuf, line)
	}
	flush()
	if len(matched) == 0 {
		out := *doc
		out.Content = ""
		out.Bytes = 0
		return &out, nil
	}
	joined := strings.Join(matched, "\n\n---\n\n")
	if len(joined) > 48000 {
		joined = joined[:48000] + "\n\n[truncated — narrow section query]"
	}
	out := *doc
	out.Content = joined
	out.Bytes = len(joined)
	return &out, nil
}

// Dictionary returns all embedded MIT lexical entries.
func Dictionary() ([]DictEntry, error) {
	initCanon()
	if canonErr != nil {
		return nil, canonErr
	}
	out := make([]DictEntry, len(canonDict))
	copy(out, canonDict)
	return out, nil
}

// LookupTerm searches embedded MIT verbs, modifiers, entities, aliases, and meanings offline.
func LookupTerm(query string, limit int) ([]DictEntry, error) {
	initCanon()
	if canonErr != nil {
		return nil, canonErr
	}
	if limit <= 0 {
		limit = 20
	}
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		out := make([]DictEntry, 0, min(limit, len(canonDict)))
		for i := 0; i < len(canonDict) && i < limit; i++ {
			out = append(out, canonDict[i])
		}
		return out, nil
	}
	type scored struct {
		entry DictEntry
		rank  int
	}
	var hits []scored
	for _, e := range canonDict {
		ln := strings.ToLower(e.Name)
		lw := strings.ToLower(e.Word)
		la := strings.ToLower(e.Alias)
		lm := strings.ToLower(e.Meaning)
		lc := strings.ToLower(e.Category)
		rank := 0
		switch {
		case ln == q || lw == q || la == q:
			rank = 100
		case strings.HasPrefix(ln, q) || strings.HasPrefix(lw, q):
			rank = 70
		case strings.Contains(ln, q) || strings.Contains(lw, q) || strings.Contains(lc, q):
			rank = 40
		case strings.Contains(lm, q) || strings.Contains(strings.ToLower(e.Values), q):
			rank = 20
		}
		if rank > 0 {
			hits = append(hits, scored{entry: e, rank: rank})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].rank != hits[j].rank {
			return hits[i].rank > hits[j].rank
		}
		return hits[i].entry.Name < hits[j].entry.Name
	})
	out := make([]DictEntry, 0, min(limit, len(hits)))
	for i := 0; i < len(hits) && i < limit; i++ {
		out = append(out, hits[i].entry)
	}
	return out, nil
}

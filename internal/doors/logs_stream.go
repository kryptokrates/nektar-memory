package doors

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/chain"
	"github.com/kryptokrates/nektar-core/store"
)

// BlogsStreamRecord tracks an appended RFC 6962 `blogs` batch (`blb\x01`) and interval anchor (`bla\x01`)
// for verbatim owner log files (`log/**`) committed via git-remote-nektar.
type BlogsStreamRecord struct {
	Stream       string `json:"stream"`
	Seq          uint64 `json:"seq"`
	Path         string `json:"path"`
	LineCount    uint64 `json:"lineCount"`
	Commitment   string `json:"commitment"`
	IntervalRoot string `json:"intervalRoot"`
	TimestampMS  uint64 `json:"timestampMs"`
	BatchCBORB64 string `json:"batchCborB64,omitempty"`
}

type blogsStreamState struct {
	Stream      string   `json:"stream"`
	LastSeq     uint64   `json:"lastSeq"`
	LastCommit  string   `json:"lastCommit"`
	Commitments []string `json:"commitments"`
}

// AppendOwnerLogStream appends a verbatim `log/**` payload onto a canonical LightBSV `blogs` stream
// (`blb\x01` + RFC 6962 `BlogsIntervalRoot` `bla\x01`) persisted in kv for offline inclusion verification.
func AppendOwnerLogStream(db *store.DB, port *chain.Port, space, relPath string, content []byte) (*BlogsStreamRecord, error) {
	if db == nil || port == nil {
		return nil, errors.New("doors: db and chain port required for blogs stream")
	}
	pubBytes, err := hex.DecodeString(strings.TrimSpace(port.IdentityPubHex()))
	if err != nil || len(pubBytes) != 33 {
		return nil, errors.New("doors: invalid producer identity pubkey")
	}
	streamName := bstack.NormalizeBlogsStream("nektar_" + space)
	kvKey := "blogs_stream:" + streamName
	st := blogsStreamState{Stream: streamName}
	if raw, ok, _ := db.GetKV(kvKey); ok && raw != "" {
		_ = json.Unmarshal([]byte(raw), &st)
	}

	// Normalize content to valid UTF-8 LF-terminated lines required by BlogsBatch.Validate().
	norm := strings.ReplaceAll(string(content), "\r\n", "\n")
	if norm == "" {
		norm = "# empty log\n"
	}
	if !strings.HasSuffix(norm, "\n") {
		norm += "\n"
	}
	rawBytes := []byte(norm)
	lineCount := uint64(strings.Count(norm, "\n"))

	var prev [32]byte
	if st.LastSeq > 0 && st.LastCommit != "" {
		if b, dErr := hex.DecodeString(st.LastCommit); dErr == nil && len(b) == 32 {
			copy(prev[:], b)
		}
	}
	nextSeq := st.LastSeq + 1
	nowMS := uint64(time.Now().UnixMilli()) // #nosec G115 -- unix ms > 0

	batch := &bstack.BlogsBatch{
		Producer:  pubBytes,
		Stream:    streamName,
		Seq:       nextSeq,
		Prev:      prev,
		Timestamp: nowMS,
		Count:     lineCount,
		Encoding:  bstack.BlogsEncodingLines,
		Profile:   bstack.BlogsProfileFull,
		Content:   rawBytes,
		Size:      uint64(len(rawBytes)),
	}
	cborBytes, err := batch.Encode()
	if err != nil {
		return nil, fmt.Errorf("doors: encode blogs batch: %w", err)
	}
	commitSum := sha256.Sum256(cborBytes)
	commitHex := hex.EncodeToString(commitSum[:])

	st.LastSeq = nextSeq
	st.LastCommit = commitHex
	st.Commitments = append(st.Commitments, commitHex)

	commits32 := make([][32]byte, 0, len(st.Commitments))
	for _, h := range st.Commitments {
		var c [32]byte
		if rawH, dErr := hex.DecodeString(h); dErr == nil && len(rawH) == 32 {
			copy(c[:], rawH)
		}
		commits32 = append(commits32, c)
	}
	root := bstack.BlogsIntervalRoot(commits32)
	rootHex := hex.EncodeToString(root[:])

	// Validate canonical interval anchor structure too (`bla\x01`).
	anchor := &bstack.BlogsAnchor{
		Producer:  pubBytes,
		Stream:    streamName,
		Interval:  1,
		First:     1,
		Count:     uint64(len(commits32)),
		Root:      root,
		Timestamp: nowMS,
	}
	if _, err := anchor.Encode(); err != nil {
		return nil, fmt.Errorf("doors: encode blogs anchor: %w", err)
	}

	stRaw, _ := json.Marshal(st)
	if err := db.SetKV(kvKey, string(stRaw)); err != nil {
		return nil, err
	}
	rec := &BlogsStreamRecord{
		Stream:       streamName,
		Seq:          nextSeq,
		Path:         relPath,
		LineCount:    lineCount,
		Commitment:   commitHex,
		IntervalRoot: rootHex,
		TimestampMS:  nowMS,
		BatchCBORB64: base64.StdEncoding.EncodeToString(cborBytes),
	}
	recRaw, _ := json.Marshal(rec)
	_ = db.SetKV(fmt.Sprintf("blogs_batch:%s:%d", streamName, nextSeq), string(recRaw))
	if nextSeq > 256 {
		_ = db.DeleteKV(fmt.Sprintf("blogs_batch:%s:%d", streamName, nextSeq-256))
	}
	return rec, nil
}

// BlogsStreamSummary is a secret-free overview of an RFC 6962 L80 owner log stream for the unified UI.
type BlogsStreamSummary struct {
	Stream       string `json:"stream"`
	BatchCount   uint64 `json:"batchCount"`
	LastCommit   string `json:"lastCommit,omitempty"`
	IntervalRoot string `json:"intervalRoot,omitempty"`
}

// GetOwnerLogStreamSummary returns secret-free metadata for a space's RFC 6962 `blogs` stream.
func GetOwnerLogStreamSummary(db *store.DB, space string) *BlogsStreamSummary {
	streamName := bstack.NormalizeBlogsStream("nektar_" + space)
	out := &BlogsStreamSummary{Stream: streamName}
	if db == nil {
		return out
	}
	raw, ok, err := db.GetKV("blogs_stream:" + streamName)
	if err != nil || !ok || raw == "" {
		return out
	}
	var st blogsStreamState
	if json.Unmarshal([]byte(raw), &st) != nil {
		return out
	}
	out.BatchCount = st.LastSeq
	out.LastCommit = st.LastCommit
	if len(st.Commitments) > 0 {
		commits32 := make([][32]byte, 0, len(st.Commitments))
		for _, h := range st.Commitments {
			var c [32]byte
			if rawH, dErr := hex.DecodeString(h); dErr == nil && len(rawH) == 32 {
				copy(c[:], rawH)
			}
			commits32 = append(commits32, c)
		}
		root := bstack.BlogsIntervalRoot(commits32)
		out.IntervalRoot = hex.EncodeToString(root[:])
	}
	return out
}

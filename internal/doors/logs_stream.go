package doors

import (
	"context"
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
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/store"
)

// BlogsLogShard reuses the reserved __access__ system shard for immutable RFC 6962 owner log batches.
const BlogsLogShard = "__access__"

// BlogsStreamRecord tracks an appended RFC 6962 `blogs` batch (`blb\x01`) and interval anchor (`bla\x01`)
// for verbatim owner log files (`log/**`) committed as Vault Access Level fragments.
type BlogsStreamRecord struct {
	Stream        string `json:"stream"`
	Seq           uint64 `json:"seq"`
	Path          string `json:"path"`
	LineCount     uint64 `json:"lineCount"`
	Commitment    string `json:"commitment"`
	IntervalRoot  string `json:"intervalRoot"`
	TimestampMS   uint64 `json:"timestampMs"`
	BatchCBORB64  string `json:"batchCborB64,omitempty"`
	AnchorCBORB64 string `json:"anchorCborB64,omitempty"`
}

func replayStreamCommitments(db *store.DB, streamName string) (lastSeq uint64, lastCommit string, lastAnchorPrev [32]byte, commitments []string) {
	if db == nil {
		return 0, "", [32]byte{}, nil
	}
	frags, err := db.ListFragments(BlogsLogShard)
	if err != nil {
		return 0, "", [32]byte{}, nil
	}
	for _, f := range frags {
		if f.Forgotten || f.Class != "blogs-batch" || len(f.Data) == 0 {
			continue
		}
		if len(f.Provenance) > 0 {
			if hdpBytes, hErr := hex.DecodeString(strings.TrimSpace(f.HDP)); hErr != nil || len(hdpBytes) != 32 || !core.VerifyHDP(f.Data, f.Provenance, hdpBytes) {
				continue
			}
		}
		var rec BlogsStreamRecord
		if json.Unmarshal(f.Data, &rec) != nil || rec.Stream != streamName {
			continue
		}
		lastSeq = rec.Seq
		lastCommit = rec.Commitment
		if rawAnc, aErr := base64.StdEncoding.DecodeString(rec.AnchorCBORB64); aErr == nil && len(rawAnc) > 0 {
			lastAnchorPrev = sha256.Sum256(rawAnc)
		} else {
			lastAnchorPrev = sha256.Sum256([]byte(rec.Commitment))
		}
		commitments = append(commitments, rec.Commitment)
	}
	return lastSeq, lastCommit, lastAnchorPrev, commitments
}

func computeBlogsIntervalRoot(commitments []string) ([][32]byte, [32]byte, string) {
	commits32 := make([][32]byte, 0, len(commitments))
	for _, h := range commitments {
		var c [32]byte
		if rawH, err := hex.DecodeString(h); err == nil && len(rawH) == 32 {
			copy(c[:], rawH)
		}
		commits32 = append(commits32, c)
	}
	root := bstack.BlogsIntervalRoot(commits32)
	return commits32, root, hex.EncodeToString(root[:])
}

// AppendOwnerLogStream appends a verbatim `log/**` payload onto a canonical LightBSV `blogs` stream
// (`blb\x01` + RFC 6962 `BlogsIntervalRoot` `bla\x01`) committed as an immutable Level-80 fragment in __access__.
func AppendOwnerLogStream(db *store.DB, port *chain.Port, space, relPath string, content []byte) (*BlogsStreamRecord, error) {
	if db == nil || port == nil {
		return nil, errors.New("doors: db and chain port required for blogs stream")
	}
	pubHex := strings.TrimSpace(port.IdentityPubHex())
	pubBytes, err := hex.DecodeString(pubHex)
	if err != nil || len(pubBytes) != 33 {
		return nil, errors.New("doors: invalid producer identity pubkey")
	}
	streamName := bstack.NormalizeBlogsStream("nektar_" + space)
	lastSeq, lastCommit, lastAnchorPrev, commitments := replayStreamCommitments(db, streamName)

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
	if lastSeq > 0 && lastCommit != "" {
		if b, dErr := hex.DecodeString(lastCommit); dErr == nil && len(b) == 32 {
			copy(prev[:], b)
		}
	}
	nextSeq := lastSeq + 1
	nowMS := uint64(time.Now().UnixMilli()) // #nosec G115 -- unix ms > 0

	batch := &bstack.BlogsBatch{
		Producer: pubBytes, Stream: streamName, Seq: nextSeq, Prev: prev,
		Timestamp: nowMS, Count: lineCount, Encoding: bstack.BlogsEncodingLines,
		Profile: bstack.BlogsProfileFull, Content: rawBytes, Size: uint64(len(rawBytes)),
	}
	cborBytes, err := batch.Encode()
	if err != nil {
		return nil, fmt.Errorf("doors: encode blogs batch: %w", err)
	}
	commitSum := sha256.Sum256(cborBytes)
	commitHex := hex.EncodeToString(commitSum[:])
	commitments = append(commitments, commitHex)
	commits32, root, rootHex := computeBlogsIntervalRoot(commitments)

	var anchorPrev [32]byte
	if nextSeq > 1 {
		anchorPrev = lastAnchorPrev
	}
	anchor := &bstack.BlogsAnchor{
		Producer: pubBytes, Stream: streamName, Interval: nextSeq, Prev: anchorPrev, First: 1,
		Count: uint64(len(commits32)), Root: root, Timestamp: nowMS,
	}
	anchorBytes, err := anchor.Encode()
	if err != nil {
		return nil, fmt.Errorf("doors: encode blogs anchor: %w", err)
	}
	anchorB64 := base64.StdEncoding.EncodeToString(anchorBytes)
	// Seal raw CBOR batch (contains verbatim owner log lines) at rest in Ciphertext under a per-batch context;
	// keep only secret-free metadata in Data so plaintext logs never land in fragments.data.
	ciphertext, err := port.EncryptAtRest(context.Background(), fmt.Sprintf("blogs:%s:%d", streamName, nextSeq), cborBytes)
	if err != nil {
		return nil, fmt.Errorf("doors: seal blogs batch: %w", err)
	}
	metaRec := BlogsStreamRecord{
		Stream: streamName, Seq: nextSeq, Path: relPath, LineCount: lineCount,
		Commitment: commitHex, IntervalRoot: rootHex, TimestampMS: nowMS,
		AnchorCBORB64: anchorB64,
	}
	metaRaw, err := json.Marshal(&metaRec)
	if err != nil {
		return nil, err
	}
	rec := &BlogsStreamRecord{
		Stream: streamName, Seq: nextSeq, Path: relPath, LineCount: lineCount,
		Commitment: commitHex, IntervalRoot: rootHex, TimestampMS: nowMS,
		BatchCBORB64:  base64.StdEncoding.EncodeToString(cborBytes),
		AnchorCBORB64: anchorB64,
	}
	nowUnix := time.Now().Unix()
	signPubHex, pkErr := port.SigningPubKeyHex(context.Background())
	if pkErr != nil {
		return nil, fmt.Errorf("doors: resolve signing pubkey for blogs fragment: %w", pkErr)
	}
	prov := core.Provenance{Source: "doors:blogs", Time: nowUnix, SignerPub: strings.ToLower(strings.TrimSpace(signPubHex))}
	sig, sErr := port.SignDigest(context.Background(), core.ProvenanceDigest(metaRaw, prov))
	if sErr != nil {
		return nil, fmt.Errorf("doors: sign blogs fragment: %w", sErr)
	}
	prov.Signature = sig
	provBytes, pErr := core.SerializeProvenanceChecked(prov)
	if pErr != nil {
		return nil, fmt.Errorf("doors: serialize blogs provenance: %w", pErr)
	}
	hdp := core.ComputeHDPV2(metaRaw, prov)
	leaf := core.ComputeLeaf(core.Fragment{Data: metaRaw, Ciphertext: ciphertext, Provenance: prov, HDP: hdp, RecordClass: core.RecordClassFragment, Level: 80})
	if _, _, err := db.AppendFragment(store.FragmentRecord{
		Shard: BlogsLogShard, HDP: core.ToHex(hdp), Leaf: core.ToHex(leaf),
		Data: metaRaw, Ciphertext: ciphertext, Provenance: provBytes, Level: 80, Class: "blogs-batch",
		RecordClass: core.RecordClassFragment, CreatedAt: nowUnix, BatchN: -1, LeafIndex: -1,
	}); err != nil {
		return nil, fmt.Errorf("doors: append blogs fragment: %w", err)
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

// GetOwnerLogStreamSummary replays secret-free metadata for a space's RFC 6962 `blogs` stream from __access__.
func GetOwnerLogStreamSummary(db *store.DB, space string) *BlogsStreamSummary {
	streamName := bstack.NormalizeBlogsStream("nektar_" + space)
	out := &BlogsStreamSummary{Stream: streamName}
	lastSeq, lastCommit, _, commitments := replayStreamCommitments(db, streamName)
	out.BatchCount = lastSeq
	out.LastCommit = lastCommit
	if len(commitments) > 0 {
		_, _, out.IntervalRoot = computeBlogsIntervalRoot(commitments)
	}
	return out
}

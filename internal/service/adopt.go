package service

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/receipt"

	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
)

var (
	// ErrAdoptInvalidProof is returned fail-closed when a transferred payload is not a valid nektar-memory-packet.
	ErrAdoptInvalidProof = errors.New("adopt: invalid MemoryPacket (only nektar-memory-packet is accepted)")

	// ErrAdoptReceiptVerifyOnly rejects .receipt.json files passed to adopt (.receipt.json is strictly verify-only).
	ErrAdoptReceiptVerifyOnly = errors.New("adopt: .receipt.json is verify-only — run 'nektar verify <file>'; transfer memories using a MemoryPacket")

	// ErrAdoptPoisonBlocked rejects incoming MemoryPackets carrying secrets, prompt injections, boundary overrides, or security downgrades.
	ErrAdoptPoisonBlocked = errors.New("adopt: blocked unsafe content in external MemoryPacket")

	// ErrAdoptOutdated rejects incoming MemoryPackets whose origin fragments were superseded, contradicted, forgotten, or forked.
	ErrAdoptOutdated = errors.New("adopt: incoming MemoryPacket is outdated (superseded, contradicted, forgotten, or forked)")

	// ErrAdoptFreshnessUnavailable fails closed when online freshness verification cannot reach nektar Rules (:18420).
	ErrAdoptFreshnessUnavailable = errors.New("adopt: online freshness check unavailable — start 'nektar up' or pass --offline to import unchecked into quarantine")

	// ErrAdoptSenderNotAllowed rejects packets whose OriginSignerPub / forwarding signer is outside receiver AllowSenders.
	ErrAdoptSenderNotAllowed = errors.New("adopt: packet signer is not in receiver allowSenders grant (Paper §6)")

	// ErrAdoptOfflineStale rejects offline packets older than the caller's MaxOfflineAgeSec freshness bound.
	ErrAdoptOfflineStale = errors.New("adopt: offline packet exceeds maxOfflineAgeSec anchor window")
)

// AdoptRequest configures verified import of a canonical MemoryPacket ("nektar-memory-packet").
type AdoptRequest struct {
	Source           string   `json:"source"`                     // path to a nektar-memory-packet JSON file
	Space            string   `json:"space,omitempty"`            // target Space (auto-detected from CWD or defaults to "personal")
	Branch           string   `json:"branch,omitempty"`           // target branch (default "main")
	CWD              string   `json:"cwd,omitempty"`              // workspace directory for Space resolution
	DryRun           bool     `json:"dryRun,omitempty"`           // verify & preview without importing into Space
	Offline          bool     `json:"offline,omitempty"`          // skip online Overlay/SPV freshness lookup (reports UNCHECKED_OFFLINE warning)
	AllowSenders     []string `json:"allowSenders,omitempty"`     // optional receiver-side pubkey allowlist (Paper §6 Interest)
	MaxOfflineAgeSec int64    `json:"maxOfflineAgeSec,omitempty"` // optional max fragment age when Offline=true (Paper Limit #6)
}

// AdoptResult summarizes a verified MemoryPacket imported with full immutable Origin and per-fragment TransferHop lineage.
type AdoptResult struct {
	OK              bool   `json:"ok"`
	DryRun          bool   `json:"dryRun,omitempty"`
	Kind            string `json:"kind"` // "memory-packet"
	PacketID        string `json:"packetId,omitempty"`
	TargetSpace     string `json:"targetSpace"`
	OriginRepo      string `json:"originRepo,omitempty"`
	OriginSignerPub string `json:"originSignerPub,omitempty"`
	HopCount        int    `json:"hopCount,omitempty"`
	ImportedFrags   int    `json:"importedFrags"`
	UnbundledRefs   int    `json:"unbundledRefs,omitempty"`
	FreshnessStatus string `json:"freshnessStatus"` // FRESH | UNCHECKED_OFFLINE | UNCHECKED_NO_DAEMON | SUPERSEDED | ...
	FreshnessWarn   string `json:"freshnessWarning,omitempty"`
	TruthNote       string `json:"truthNote"`
}

func resolveAdoptTargetSpace(space, cwd string) string {
	sp := strings.TrimSpace(space)
	if sp != "" {
		return sp
	}
	if strings.TrimSpace(cwd) != "" {
		if root := memengine.FindProjectRoot(cwd); root != "" {
			if slug := memengine.ProjectSlug(root); slug != "" {
				return memengine.ProjectSpacePrefix + slug
			}
		}
	}
	return memengine.PersonalSpace
}

func detectReceiptOnlyJSON(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' {
		return false
	}
	var peek struct {
		Format       string          `json:"format"`
		ReceiptToken string          `json:"receiptToken"`
		Receipt      json.RawMessage `json:"receipt"`
	}
	if json.Unmarshal(trimmed, &peek) != nil {
		return false
	}
	return peek.Format == "" && (strings.TrimSpace(peek.ReceiptToken) != "" || len(peek.Receipt) > 0)
}

func screenIncomingMemoryPacket(pkt *memrepo.MemoryPacket) error {
	for _, f := range pkt.Fragments {
		if f.Forgotten {
			continue
		}
		if f.Level >= memengine.LockedNoteLevel {
			return fmt.Errorf("%w: %w (seq=%d)", ErrAdoptInvalidProof, memengine.ErrMemoryPacketLockedVaultForbidden, f.Seq)
		}
		if len(f.Data) > 0 {
			if reasons := guard.ScanExternalMarkdownForPoison(string(f.Data)); len(reasons) > 0 {
				return fmt.Errorf("%w: seq=%d (%s)", ErrAdoptPoisonBlocked, f.Seq, strings.Join(reasons, ","))
			}
		}
	}
	return nil
}

func summarizePacketOrigin(pkt *memrepo.MemoryPacket) (firstSigner string, maxHops, unbundled int) {
	for _, orig := range pkt.Origins {
		if firstSigner == "" && orig.OriginSignerPub != "" {
			firstSigner = orig.OriginSignerPub
		}
		if len(orig.Hops) > maxHops {
			maxHops = len(orig.Hops)
		}
	}
	for _, p := range pkt.Parents {
		if !p.Bundled {
			unbundled++
		}
	}
	return firstSigner, maxHops, unbundled
}

// AdoptMemoryPacket strictly verifies and imports a canonical "nektar-memory-packet".
// It is the sole cross-user transfer entry point: .receipt.json is verify-only, legacy formats fail closed,
// anti-poisoning screening runs fail-closed without mutating signed bytes, and SPV/Overlay freshness runs
// by default when online (explicit --offline reports UNCHECKED_OFFLINE).
func (a *App) AdoptMemoryPacket(ctx context.Context, req AdoptRequest) (*AdoptResult, error) {
	if a == nil || a.Engine == nil {
		return nil, errors.New("adopt: memory app unavailable")
	}
	src := strings.TrimSpace(req.Source)
	if src == "" {
		return nil, errors.New("adopt: MemoryPacket file path is required")
	}
	raw, err := os.ReadFile(filepath.Clean(src)) //nolint:gosec // operator-selected MemoryPacket file path
	if err != nil {
		return nil, fmt.Errorf("adopt: read MemoryPacket %q: %w", src, err)
	}
	if strings.HasSuffix(strings.ToLower(src), ".receipt.json") || detectReceiptOnlyJSON(raw) {
		return nil, ErrAdoptReceiptVerifyOnly
	}
	if !memrepo.IsArchiveBytes(raw) {
		return nil, fmt.Errorf("%w: unsupported or legacy format", ErrAdoptInvalidProof)
	}
	pkt, rep, err := a.Engine.InspectMemoryPacket(ctx, raw)
	if err != nil || rep == nil || !rep.OK {
		detail := "verification failed"
		if err != nil {
			detail = err.Error()
		} else if rep != nil && rep.Reason != "" {
			detail = rep.Reason
		}
		return nil, fmt.Errorf("%w: %s", ErrAdoptInvalidProof, detail)
	}
	if err := screenIncomingMemoryPacket(pkt); err != nil {
		return nil, err
	}
	if err := enforcePacketSenderAllowlist(pkt, req.AllowSenders); err != nil {
		return nil, err
	}
	targetSpace := resolveAdoptTargetSpace(req.Space, req.CWD)
	branch := strings.TrimSpace(req.Branch)
	if branch == "" {
		branch = "main"
	}
	offlineMode := req.Offline || strings.TrimSpace(os.Getenv("NEKTAR_OFFLINE")) == "1"
	if offlineMode && req.MaxOfflineAgeSec > 0 {
		if aErr := enforceOfflinePacketAgeWindow(pkt, req.MaxOfflineAgeSec, time.Now().Unix()); aErr != nil {
			return nil, aErr
		}
	}
	freshStatus, freshWarn, fErr := a.checkPacketFreshness(ctx, pkt, offlineMode)
	if fErr != nil {
		return nil, fErr
	}
	firstSigner, maxHops, unbundled := summarizePacketOrigin(pkt)
	res := &AdoptResult{
		OK: true, DryRun: req.DryRun, Kind: "memory-packet", PacketID: pkt.PacketID,
		TargetSpace: targetSpace, OriginRepo: pkt.Repo, OriginSignerPub: firstSigner,
		HopCount: maxHops, ImportedFrags: len(pkt.Fragments), UnbundledRefs: unbundled,
		FreshnessStatus: freshStatus, FreshnessWarn: freshWarn, TruthNote: receipt.TruthNote,
	}
	if req.DryRun {
		return res, nil
	}
	imp, err := a.Engine.ImportMemoryPacket(ctx, raw, targetSpace, branch, true, nil)
	if err != nil {
		if errors.Is(err, memengine.ErrMemoryPacketPoisonBlocked) {
			return nil, fmt.Errorf("%w: %w", ErrAdoptPoisonBlocked, err)
		}
		return nil, fmt.Errorf("%w: %w", ErrAdoptInvalidProof, err)
	}
	if imp != nil {
		res.ImportedFrags = imp.ImportedFrags
	}
	return res, nil
}

func (a *App) checkPacketFreshness(ctx context.Context, pkt *memrepo.MemoryPacket, offline bool) (status, warning string, err error) {
	if offline {
		return "UNCHECKED_OFFLINE", "Freshness and UTXO unspentness skipped (--offline; Paper Limit #6: mined != unspent); verify online via 'nektar up' before relying on this packet.", nil
	}
	jc := a.resolveJudgeOrEnv()
	if jc == nil {
		return "", "", ErrAdoptFreshnessUnavailable
	}
	checked := false
	for _, orig := range pkt.Origins {
		leaf := strings.ToLower(strings.TrimSpace(orig.OriginLeaf))
		if len(leaf) != 64 {
			continue
		}
		shardTag := strings.ToLower(strings.TrimSpace(orig.OriginShardTag))
		if shardTag == "" && orig.OriginBatchN == 0 && len(strings.TrimSpace(orig.OriginAnchorTxID)) == 64 {
			if rawTx, dErr := hex.DecodeString(strings.TrimSpace(orig.OriginAnchorTxID)); dErr == nil && len(rawTx) == 32 {
				shardTag = core.ComputeAnchorShardTag(rawTx)
			}
		}
		fallbackShard := ""
		if shardTag == "" && strings.TrimSpace(orig.OriginAnchorTxID) == "" {
			fallbackShard = orig.OriginShard
		}
		v, cErr := jc.CheckFreshness(ctx, judgebridge.FreshnessCheckRequest{
			Shard:      fallbackShard,
			ShardTag:   shardTag,
			OldBatchN:  orig.OriginBatchN,
			OldLeafHex: leaf,
			AnchorTxID: strings.TrimSpace(orig.OriginAnchorTxID),
		})
		if cErr != nil {
			return "", "", fmt.Errorf("%w: %w", ErrAdoptFreshnessUnavailable, cErr)
		}
		if v == nil || strings.TrimSpace(v.Status) == "" {
			return "", "", ErrAdoptFreshnessUnavailable
		}
		checked = true
		switch v.Status {
		case "SUPERSEDED", "CONTRADICTED", "FORGOTTEN", "EQUIVOCATION_DETECTED":
			return v.Status, "", fmt.Errorf("%w: %s (%s)", ErrAdoptOutdated, v.Status, v.Summary)
		default:
			status = v.Status
		}
	}
	if !checked {
		return "", "", ErrAdoptFreshnessUnavailable
	}
	return status, "", nil
}

func enforcePacketSenderAllowlist(pkt *memrepo.MemoryPacket, allowSenders []string) error {
	if len(allowSenders) == 0 || pkt == nil {
		return nil
	}
	allowed := make(map[string]bool, len(allowSenders))
	for _, pub := range allowSenders {
		norm := strings.ToLower(strings.TrimSpace(pub))
		if norm != "" {
			allowed[norm] = true
		}
	}
	if len(allowed) == 0 {
		return nil
	}
	if len(pkt.Origins) == 0 {
		return fmt.Errorf("%w: packet has zero provenance origins", ErrAdoptSenderNotAllowed)
	}
	for _, orig := range pkt.Origins {
		originSigner := strings.ToLower(strings.TrimSpace(orig.OriginSignerPub))
		if originSigner == "" {
			return fmt.Errorf("%w: missing originSignerPub", ErrAdoptSenderNotAllowed)
		}
		if len(orig.Hops) == 0 {
			if !allowed[originSigner] {
				return fmt.Errorf("%w: origin signer %q not permitted", ErrAdoptSenderNotAllowed, originSigner)
			}
			continue
		}
		if !allowed[originSigner] {
			return fmt.Errorf("%w: origin signer %q not permitted", ErrAdoptSenderNotAllowed, originSigner)
		}
		for i, hop := range orig.Hops {
			fromPub := strings.ToLower(strings.TrimSpace(hop.FromPub))
			if fromPub == "" || !allowed[fromPub] {
				return fmt.Errorf("%w: hop[%d] sender %q not permitted", ErrAdoptSenderNotAllowed, i, fromPub)
			}
		}
	}
	return nil
}

func enforceOfflinePacketAgeWindow(pkt *memrepo.MemoryPacket, maxAgeSec, nowUnix int64) error {
	if pkt == nil || maxAgeSec <= 0 {
		return nil
	}
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	for _, f := range pkt.Fragments {
		if f.Forgotten {
			continue
		}
		if f.CreatedAt <= 0 {
			return fmt.Errorf("%w: seq=%d missing createdAt under maxOfflineAgeSec", ErrAdoptOfflineStale, f.Seq)
		}
		if nowUnix-f.CreatedAt < -300 {
			return fmt.Errorf("%w: seq=%d createdAt too far in the future", ErrAdoptOfflineStale, f.Seq)
		}
		if nowUnix-f.CreatedAt > maxAgeSec {
			return fmt.Errorf("%w: seq=%d age=%ds > max=%ds", ErrAdoptOfflineStale, f.Seq, nowUnix-f.CreatedAt, maxAgeSec)
		}
	}
	return nil
}

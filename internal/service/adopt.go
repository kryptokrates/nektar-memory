package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	authhttp "github.com/bsv-blockchain/go-sdk/auth/clients/authhttp"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/guard"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/receipt"

	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/materialize"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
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
	Source           string   `json:"source,omitempty"`           // path to a nektar-memory-packet JSON file, "base64:<...>", or "inbox"
	Space            string   `json:"space,omitempty"`            // target Space (auto-detected from CWD or defaults to "personal")
	Branch           string   `json:"branch,omitempty"`           // target branch (default "main")
	CWD              string   `json:"cwd,omitempty"`              // workspace directory for Space resolution
	DryRun           bool     `json:"dryRun,omitempty"`           // verify & preview without importing into Space
	Offline          bool     `json:"offline,omitempty"`          // skip online Overlay/SPV freshness lookup (reports UNCHECKED_OFFLINE warning)
	Inbox            bool     `json:"inbox,omitempty"`            // drain & adopt incoming LightBSV bbox envelopes
	HubURL           string   `json:"hubUrl,omitempty"`           // optional Overlay Hub URL or "dir:<path>" for Inbox=true
	BboxOffice       string   `json:"bboxOffice,omitempty"`       // optional bbox office filter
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
	InboxDrained    int    `json:"inboxDrained,omitempty"`
	UnbundledRefs   int    `json:"unbundledRefs,omitempty"`
	FreshnessStatus string `json:"freshnessStatus"` // FRESH | UNCHECKED_OFFLINE | SUPERSEDED | ...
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

func screenIncomingMemoryPacket(pkt *memrepo.MemoryPacket, selfPubHex, idPubHex string) error {
	vaultAttested := pkt != nil && pkt.VaultRelease != nil &&
		((selfPubHex != "" && memrepo.VerifyPacketOwnerVaultRelease(pkt, selfPubHex) == nil) ||
			(idPubHex != "" && idPubHex != selfPubHex && memrepo.VerifyPacketOwnerVaultRelease(pkt, idPubHex) == nil))
	for _, f := range pkt.Fragments {
		if f.Forgotten {
			continue
		}
		if f.Level >= memengine.LockedNoteLevel && !vaultAttested {
			return fmt.Errorf("%w: %w (seq=%d)", ErrAdoptInvalidProof, memengine.ErrMemoryPacketLockedVaultForbidden, f.Seq)
		}
		if len(f.Data) > 0 {
			var reasons []string
			if vaultAttested {
				// Recipient-attested OwnerVaultRelease may carry released secret values,
				// but MUST still fail closed on prompt injection, boundary overrides, or security downgrades.
				reasons = guard.ScanExternalMarkdownForPromptPoison(string(f.Data))
			} else {
				reasons = guard.ScanExternalMarkdownForPoison(string(f.Data))
			}
			if len(reasons) > 0 {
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

// AdoptMemoryPacket strictly verifies and imports a canonical "nektar-memory-packet" from disk,
// inline `base64:<...>`, or an incoming LightBSV `bbox` inbox (`Inbox: true` or `Source: "inbox"`).
func (a *App) AdoptMemoryPacket(ctx context.Context, req AdoptRequest) (*AdoptResult, error) {
	if a == nil || a.Engine == nil {
		return nil, errors.New("adopt: memory app unavailable")
	}
	src := strings.TrimSpace(req.Source)
	if req.Inbox || strings.EqualFold(src, "inbox") {
		return a.adoptFromBboxInbox(ctx, req)
	}
	if src == "" {
		return nil, errors.New("adopt: MemoryPacket file path or base64:<packet> is required")
	}

	var raw []byte
	var err error
	if b64, isB64 := strings.CutPrefix(src, "base64:"); isB64 {
		raw, err = base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
		if err != nil {
			return nil, fmt.Errorf("%w: invalid base64 packet: %w", ErrAdoptInvalidProof, err)
		}
	} else {
		if strings.HasSuffix(strings.ToLower(src), ".receipt.json") {
			return nil, ErrAdoptReceiptVerifyOnly
		}
		raw, err = os.ReadFile(filepath.Clean(src)) //nolint:gosec // operator-selected MemoryPacket file path
		if err != nil {
			return nil, fmt.Errorf("adopt: read MemoryPacket %q: %w", src, err)
		}
	}
	return a.adoptRawMemoryPacket(ctx, raw, req)
}

func (a *App) adoptRawMemoryPacket(ctx context.Context, raw []byte, req AdoptRequest) (*AdoptResult, error) {
	if detectReceiptOnlyJSON(raw) {
		return nil, ErrAdoptReceiptVerifyOnly
	}
	if !memrepo.IsMemoryPacketBytes(raw) {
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
	selfPub := a.OwnerProvenancePubHex(ctx)
	idPub := ""
	if a.Port != nil {
		idPub = a.Port.IdentityPubHex()
	}
	if selfPub == "" {
		selfPub = idPub
	}
	if err := screenIncomingMemoryPacket(pkt, selfPub, idPub); err != nil {
		return nil, err
	}
	if err := enforcePacketSenderAllowlist(pkt, req.AllowSenders); err != nil {
		return nil, err
	}
	targetSpace := resolveAdoptTargetSpace(req.Space, req.CWD)
	branch := firstNonEmptyStr(req.Branch, "main")
	offlineMode := req.Offline || strings.TrimSpace(os.Getenv("NEKTAR_OFFLINE")) == "1"
	if !offlineMode && len(pkt.Anchors) == 0 && strings.HasPrefix(strings.TrimSpace(req.Source), "base64:") {
		// Unanchored local/dev market packets adopted over loopback have no L1 UTXO batch yet.
		offlineMode = true
	}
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
		a.indexAdoptedPacketFragments(ctx, targetSpace, imp.ImportedSeqs)
	}
	return res, nil
}

func (a *App) indexAdoptedPacketFragments(ctx context.Context, targetSpace string, seqs []int64) {
	if a == nil || a.Index == nil || a.DB == nil || a.Engine == nil || len(seqs) == 0 {
		return
	}
	owner := memengine.OwnerPrincipal()
	for _, seq := range seqs {
		rec, err := a.DB.GetFragment(targetSpace, seq)
		if err != nil || rec.Seq == 0 || rec.Forgotten || rec.Level >= memengine.LockedNoteLevel || rec.Class == materialize.DocSpineClass || rec.Class == "retraction" {
			continue
		}
		plain, ok := a.Engine.OpenFragmentPlaintext(ctx, rec, memengine.OpenPlaintextOpts{Principal: owner})
		if !ok || len(plain) == 0 {
			continue
		}
		var provSrc string
		var mod *core.Modality
		if len(rec.Provenance) > 0 {
			if prov, pErr := core.ParseProvenance(rec.Provenance); pErr == nil {
				provSrc = strings.TrimSpace(prov.Source)
				mod = prov.Modality
			}
		}
		body := string(plain)
		_ = a.Index.IndexFragment(ctx, targetSpace, rec.Seq, rec.Level, rec.Path, body)
		a.Index.ClassifyAndRecordNoteBasis(ctx, memindex.EpistemicClassifyInput{
			Shard:            targetSpace,
			Seq:              rec.Seq,
			RelPath:          rec.Path,
			Body:             body,
			ClientID:         firstNonEmptyStr(provSrc, "adopt"),
			NoteClass:        rec.Class,
			Modality:         mod,
			Tainted:          true,
			HasForeignOrigin: true,
		})
	}
}

func (a *App) readLocalBboxInboxFiles(ctx context.Context, inboxDir string) ([]*bstack.OpenedBboxHandoff, []string) {
	if inboxDir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(inboxDir)
	if err != nil {
		return nil, nil
	}
	var opened []*bstack.OpenedBboxHandoff
	var localFiles []string
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(strings.ToLower(ent.Name()), ".cbor") {
			continue
		}
		full := filepath.Join(inboxDir, ent.Name())
		rawCBOR, rErr := os.ReadFile(full) //nolint:gosec // local DataDir/inbox CBOR envelope
		if rErr != nil {
			continue
		}
		op, oErr := bstack.OpenBboxHandoffEnvelope(ctx, a.Port.WalletInterface(), rawCBOR)
		if oErr != nil || len(op.PacketBytes) == 0 {
			continue
		}
		opened = append(opened, op)
		localFiles = append(localFiles, full)
	}
	return opened, localFiles
}

func (a *App) adoptFromBboxInbox(ctx context.Context, req AdoptRequest) (*AdoptResult, error) {
	if a.Port == nil || a.Port.WalletInterface() == nil {
		return nil, errors.New("adopt: local wallet decrypter unavailable for bbox inbox")
	}
	hubTarget := strings.TrimSpace(req.HubURL)
	inboxDir := ""
	if dirPath, isDir := strings.CutPrefix(hubTarget, "dir:"); isDir {
		inboxDir = filepath.Clean(strings.TrimSpace(dirPath))
	} else if a.DataDir != "" {
		inboxDir = filepath.Join(a.DataDir, "inbox")
	}
	opened, localFiles := a.readLocalBboxInboxFiles(ctx, inboxDir)
	if hubTarget != "" && !strings.HasPrefix(hubTarget, "dir:") {
		af := authhttp.New(a.Port.WalletInterface())
		remoteItems, rErr := bstack.DrainBboxFastlaneInbox(ctx, a.Port.WalletInterface(), af, hubTarget, req.BboxOffice, !req.DryRun)
		if rErr != nil && len(opened) == 0 {
			return nil, rErr
		}
		for _, op := range remoteItems {
			if len(op.PacketBytes) > 0 {
				opened = append(opened, op)
			}
		}
	}
	targetSpace := resolveAdoptTargetSpace(req.Space, req.CWD)
	if len(opened) == 0 {
		return &AdoptResult{OK: true, DryRun: req.DryRun, Kind: "memory-packet", TargetSpace: targetSpace, TruthNote: receipt.TruthNote}, nil
	}
	var agg *AdoptResult
	for i, op := range opened {
		subRes, sErr := a.adoptRawMemoryPacket(ctx, op.PacketBytes, req)
		if sErr != nil {
			return nil, sErr
		}
		if !req.DryRun && i < len(localFiles) {
			_ = os.Remove(localFiles[i])
		}
		if agg == nil {
			agg = subRes
		} else {
			agg.ImportedFrags += subRes.ImportedFrags
			agg.UnbundledRefs += subRes.UnbundledRefs
		}
		agg.InboxDrained++
	}
	return agg, nil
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
		if originSigner == "" || !allowed[originSigner] {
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

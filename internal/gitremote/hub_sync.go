package gitremote

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/chirp"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

const (
	gitRemoteShardPrefix    = "gitremote:"
	extKeyGitBranch         = uint64(101)
	extKeyGitSourceHub      = uint64(103)
	extKeyGitPushedAtUnix   = uint64(105)
	maxHubLookupAnswerBytes = 8 << 20
)

var errLiveCarrierUnfunded = errors.New("gitremote: unfunded wallet on live network")

type remoteSpaceHead struct {
	Branch       string
	ChirpRootHex string
	ZipSHA256Hex string
	SourceHubURL string
	PublisherPub string
	PushedAtUnix int64
}

func buildSignedGitRemotePacket(ctx context.Context, app *service.App, space, branch string) ([]byte, error) {
	files, err := collectShareableFilesForBranch(ctx, app, space, branch, true)
	if err != nil {
		return nil, err
	}
	for p, body := range files {
		clean := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(p)), "./")
		if clean == "" || strings.HasPrefix(strings.ToLower(clean), "log/") {
			continue
		}
		if err := doors.CheckPushSecretSafety(clean, body); err != nil {
			return nil, fmt.Errorf("gitremote: export refused unsafe file %s: %w", clean, err)
		}
	}
	_, _, raw, err := app.Engine.ExportMemoryPacket(ctx, memengine.ForwardMemoryPacketOpts{
		Repo:         space,
		Branch:       branch,
		DisallowBorg: true,
	})
	return raw, err
}

// replicateArchiveToHub uploads the signed, Public-zone canonical MemoryPacket to the target LightBSV Hub
// via BRC-104 + BRC-167 CHIRP (`/chirp/v1/uploads`), mirrors best-effort to any additional NEKTAR_HUB_URLS,
// and publishes a signed KindLawBookRelease head pointer on `ls_nektar` for cross-hub GASP discovery.
func replicateArchiveToHub(ctx context.Context, app *service.App, space, branch, hubURL string) (string, error) {
	if app != nil && app.Network != "memory" && core.IsOfflineMode(app.DataDir) {
		return "", core.ErrOfflineMode
	}
	zipBytes, err := buildSignedGitRemotePacket(ctx, app, space, branch)
	if err != nil {
		return "", err
	}
	objStore := app.Objects
	if objStore == nil {
		objStore = bstack.NewMemoryObjectStore()
	}
	_, rootHash, hashes, err := bstack.StoreChirpWithHashes(objStore, zipBytes)
	if err != nil {
		return "", fmt.Errorf("stage chirp closure: %w", err)
	}
	reqTimeout := 25 * time.Second
	reqCtx, cancel := context.WithTimeout(ctx, reqTimeout)
	defer cancel()
	hc := hubHTTPClient(app)

	if err := bstack.UploadChirpClosure(reqCtx, app.Port.WalletInterface(), hc, hubURL, rootHash, objStore, hashes, 3600); err != nil {
		return "", err
	}
	rootHex := hex.EncodeToString(rootHash[:])

	// Mirror encrypted CHIRP closure best-effort to secondary hubs configured in NEKTAR_HUB_URLS
	// so cross-hub clones (`overlay.nektar.run` -> `overlay2.nektar.run`) serve objects locally from every hub.
	for _, peer := range collectCandidateHubs(hubURL) {
		if strings.EqualFold(peer, strings.TrimRight(strings.TrimSpace(hubURL), "/")) {
			continue
		}
		_ = bstack.UploadChirpClosure(reqCtx, app.Port.WalletInterface(), hc, peer, rootHash, objStore, hashes, 3600)
	}

	// Signed KindLawBookRelease head announcement onto `tm_nektar_<net>_<lane>` for cross-hub GASP discovery.
	zipSum := sha256.Sum256(zipBytes)
	if aErr := announceRemoteSpaceHeadBestEffort(reqCtx, app, hc, hubURL, space, branch, rootHex, hex.EncodeToString(zipSum[:])); aErr != nil {
		if errors.Is(aErr, errLiveCarrierUnfunded) {
			hubHost := strings.TrimPrefix(strings.TrimPrefix(strings.TrimRight(strings.TrimSpace(hubURL), "/"), "https://"), "http://")
			_, _ = fmt.Fprintf(os.Stderr, "git-remote-nektar: head discovery skipped (unfunded wallet); clone directly with: git clone nektar://%s/%s@%s\n", hubHost, space, rootHex)
		} else {
			_, _ = fmt.Fprintf(os.Stderr, "git-remote-nektar: warn: head announce skipped: %v\n", aErr)
		}
	}

	return rootHex, nil
}

func announceRemoteSpaceHeadBestEffort(
	ctx context.Context,
	app *service.App,
	hc *http.Client,
	hubURL, space, branch, chirpRootHex, zipSHA256Hex string,
) error {
	if app == nil || app.Port == nil || app.Port.WalletInterface() == nil {
		return nil
	}
	pubHex := app.Port.IdentityPubHex()
	if len(pubHex) != 66 {
		return errors.New("gitremote: missing 33-byte identity pubkey")
	}
	shardDomain := gitRemoteShardPrefix + strings.ToLower(strings.TrimSpace(space))
	now := time.Now()
	ad := bstack.LawBookReleaseAd{
		ReleaseID:     fmt.Sprintf("gitremote:%s:%s:%d", strings.ToLower(strings.TrimSpace(space)), branch, now.UnixMilli()),
		Pub:           pubHex,
		Net:           app.Network,
		Shard:         shardDomain,
		ABoxRoot:      zipSHA256Hex,
		RulesRoot:     chirpRootHex,
		BstoreHashHex: chirpRootHex,
		Exp:           now.Add(7 * 24 * time.Hour).UnixMilli(),
		Extra: []cbor.Pair{
			{Key: extKeyGitBranch, Val: branch},
			{Key: extKeyGitSourceHub, Val: strings.TrimRight(strings.TrimSpace(hubURL), "/")},
			{Key: extKeyGitPushedAtUnix, Val: now.Unix()},
		},
	}
	rawCBOR, err := ad.EncodeCanonicalCBOR()
	if err != nil {
		return err
	}
	sigHex, err := bstack.SignArtifactRawWithWallet(ctx, app.Port.WalletInterface(), ad.DomainTag(), rawCBOR)
	if err != nil {
		return err
	}
	payload, err := bstack.NewLawBookReleasePayload(bstack.SignedLawBookRelease{
		Release: ad,
		Sig:     sigHex,
		RawCBOR: rawCBOR,
	})
	if err != nil {
		return err
	}
	payloadBytes, err := bstack.EncodePayload(payload)
	if err != nil {
		return err
	}
	beef, err := mintGitRemoteCarrierBEEF(ctx, app, payloadBytes)
	if err != nil || len(beef) == 0 {
		return err
	}
	topic := bstack.LaneOf(app.Network, shardDomain)
	return submitCarrierBEEFToHub(ctx, hc, hubURL, topic, beef)
}

func mintGitRemoteCarrierBEEF(ctx context.Context, app *service.App, payloadBytes []byte) ([]byte, error) {
	w := app.Port.WalletInterface()
	fundLock, err := carrier.FundingLock(ctx, w, bstack.Originator, bstack.MarketCarrierParams)
	if err != nil {
		return nil, err
	}
	var fundTx *transaction.Transaction
	if app.Network == "main" || app.Network == "testnet" {
		ftx, _, fee, spend, bErr := app.Port.BuildFundedTxWithBasket(ctx, []*transaction.TransactionOutput{{
			Satoshis:      1,
			LockingScript: fundLock,
		}}, "nektar git-remote head announcement", []string{"gitremote"}, nil)
		if bErr != nil || ftx == nil {
			// Never submit a fake synthetic MerklePath carrier to live Mainnet/Testnet hubs:
			// surface a clean unfunded sentinel so the caller prints the direct @<chirpRoot> clone command.
			return nil, fmt.Errorf("%w: %w", errLiveCarrierUnfunded, bErr)
		}
		// Persist write-ahead pending carrier txid before broadcasting so crash recovery can track spend.
		if app.DB != nil {
			_ = app.DB.SetKV("gitremote_pending_carrier:"+ftx.TxID().String(), strconv.FormatInt(time.Now().Unix(), 10))
		}
		if _, brErr := app.Port.Broadcast(ctx, ftx, fee, spend); brErr != nil {
			return nil, fmt.Errorf("gitremote: broadcast nk\\x02 funding tx: %w", brErr)
		}
		if app.DB != nil {
			_ = app.DB.DeleteKV("gitremote_pending_carrier:" + ftx.TxID().String())
		}
		fundTx = ftx
	}
	if fundTx == nil {
		// Local memory/regtest synthetic nk\x02 funding parent (admitted on non-live / local hubs).
		fundTx = transaction.NewTransaction()
		var anchorHash chainhash.Hash
		_, _ = rand.Read(anchorHash[:])
		emptyUnlock := &script.Script{}
		_ = emptyUnlock.AppendOpcodes(script.OpTRUE)
		fundTx.AddInput(&transaction.TransactionInput{
			SourceTXID:       &anchorHash,
			SourceTxOutIndex: 0,
			UnlockingScript:  emptyUnlock,
			SequenceNumber:   transaction.DefaultSequenceNumber,
		})
		fundTx.AddOutput(&transaction.TransactionOutput{
			Satoshis:      1,
			LockingScript: fundLock,
		})
		fundTxID := fundTx.TxID()
		fundTx.MerklePath = transaction.NewMerklePath(1, [][]*transaction.PathElement{{
			{Offset: 0, Hash: fundTxID, Txid: func() *bool { b := true; return &b }()},
		}})
	}
	carrierTx, err := carrier.Mint(ctx, w, bstack.Originator, bstack.MarketCarrierParams, payloadBytes, fundTx, 0)
	if err != nil {
		return nil, err
	}
	if len(carrierTx.Inputs) > 0 {
		carrierTx.Inputs[0].SourceTransaction = fundTx
	}
	return carrierTx.AtomicBEEF(false)
}

func submitCarrierBEEFToHub(ctx context.Context, hc *http.Client, hubURL, topic string, beef []byte) error {
	target := strings.TrimRight(strings.TrimSpace(hubURL), "/") + "/submit"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(beef))
	if err != nil {
		return err
	}
	topicsJSON, _ := json.Marshal([]string{topic})
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Topics", string(topicsJSON))
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("hub submit HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return verifyHubSubmitSTEAK(topic, raw)
}

// verifyHubSubmitSTEAK checks the BSV overlay STEAK admission response returned by POST /submit.
// Live LightBSV hubs return HTTP 200 with `{ "<topic>": { "outputsToAdmit": [...] } }` even when
// a topic manager refuses a carrier (`outputsToAdmit: []`). Reject zero-admitted STEAK responses!
func verifyHubSubmitSTEAK(topic string, raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	var steak map[string]struct {
		OutputsToAdmit []uint32 `json:"outputsToAdmit"`
	}
	if err := json.Unmarshal(trimmed, &steak); err != nil {
		return nil //nolint:nilerr // non-STEAK HTTP response body; caller already verified 2xx status
	}
	if entry, ok := steak[topic]; ok {
		if len(entry.OutputsToAdmit) == 0 {
			return fmt.Errorf("hub submit %s refused carrier (STEAK outputsToAdmit=0)", topic)
		}
		return nil
	}
	// If the map contains other tm_nektar_* STEAK keys but none admitted any output, fail closed.
	sawTopic := false
	for k, entry := range steak {
		if strings.HasPrefix(k, "tm_") {
			sawTopic = true
			if len(entry.OutputsToAdmit) > 0 {
				return nil
			}
		}
	}
	if sawTopic {
		return fmt.Errorf("hub submit %s refused carrier (no topic admitted outputs)", topic)
	}
	return nil
}

// syncSpaceFromHub fetches the latest verified shareable archive(s) for target from LightBSV Hub(s)
// via `ls_nektar` KindLawBookRelease discovery or explicit pinned CHIRP root (`nektar://<hub>/<space>@<root>`),
// verifies every CHIRP block SHA-256 + MemoryPacket signature, and imports shareable fragments into local storage.
func syncSpaceFromHub(ctx context.Context, app *service.App, target *RemoteTarget) error {
	if app == nil || target == nil {
		return nil
	}
	if app.Network != "memory" && core.IsOfflineMode(app.DataDir) {
		return core.ErrOfflineMode
	}
	hubs := collectCandidateHubs(target.HubURL)
	if len(hubs) == 0 {
		return nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	hc := hubHTTPClient(app)

	var heads []remoteSpaceHead
	pinnedRoot := strings.ToLower(strings.TrimSpace(target.ChirpRootHex))
	if pinnedRoot == "" {
		pinnedRoot = strings.ToLower(strings.TrimSpace(os.Getenv("NEKTAR_CLONE_CHIRP_ROOT")))
	}
	if len(pinnedRoot) == 64 {
		branch := strings.TrimSpace(os.Getenv("NEKTAR_CLONE_BRANCH"))
		if branch == "" {
			branch = "main"
		}
		heads = append(heads, remoteSpaceHead{
			Branch:       branch,
			ChirpRootHex: pinnedRoot,
			SourceHubURL: hubs[0],
		})
	} else {
		discovered, err := lookupRemoteSpaceHeads(reqCtx, hc, hubs, target.Space)
		if err != nil {
			return err
		}
		heads = discovered
	}
	if len(heads) == 0 {
		return nil
	}

	pinnedOwner := strings.ToLower(strings.TrimSpace(os.Getenv("NEKTAR_REMOTE_OWNER_PUB")))
	for _, h := range heads {
		if pinnedOwner != "" && h.PublisherPub != "" && !strings.EqualFold(h.PublisherPub, pinnedOwner) {
			continue
		}
		markerKey := fmt.Sprintf("gitremote_imported:%s:%s:%s", target.Space, h.Branch, h.ChirpRootHex)
		if done, ok, _ := app.DB.GetKV(markerKey); ok && done == "1" {
			continue
		}
		fetchHubs := append([]string(nil), hubs...)
		if h.SourceHubURL != "" {
			fetchHubs = append(fetchHubs, h.SourceHubURL)
		}
		zipBytes, err := fetchVerifiedChirpBytes(reqCtx, hc, fetchHubs, h.ChirpRootHex)
		if err != nil {
			return fmt.Errorf("gitremote: fetch CHIRP %s from %v: %w", h.ChirpRootHex[:12], fetchHubs, err)
		}
		if h.ZipSHA256Hex != "" {
			got := sha256.Sum256(zipBytes)
			if !strings.EqualFold(hex.EncodeToString(got[:]), h.ZipSHA256Hex) {
				return fmt.Errorf("gitremote: CHIRP %s archive SHA-256 mismatch (tampered)", h.ChirpRootHex[:12])
			}
		}
		if err := importVerifiedArchiveIntoLocalSpace(reqCtx, app, target.Space, h.Branch, zipBytes, pinnedOwner); err != nil {
			return err
		}
		_ = app.DB.SetKV(markerKey, "1")
	}
	return nil
}

func lookupRemoteSpaceHeads(ctx context.Context, hc *http.Client, hubs []string, space string) ([]remoteSpaceHead, error) {
	shardDomain := gitRemoteShardPrefix + strings.ToLower(strings.TrimSpace(space))
	qBody, err := json.Marshal(map[string]any{
		"service": "ls_nektar",
		"query": bstack.MarketQuery{
			Kind:   bstack.KindLawBookRelease,
			Domain: shardDomain,
			Limit:  64,
		},
	})
	if err != nil {
		return nil, err
	}
	latestByBranch := make(map[string]remoteSpaceHead)
	var firstErr error
	for _, hub := range hubs {
		target := strings.TrimRight(hub, "/") + "/lookup"
		req, rErr := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(qBody))
		if rErr != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		resp, dErr := hc.Do(req)
		if dErr != nil {
			if firstErr == nil {
				firstErr = dErr
			}
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxHubLookupAnswerBytes))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}
		heads := parseLookupAnswerSpaceHeads(raw, shardDomain)
		for _, h := range heads {
			prev, exists := latestByBranch[h.Branch]
			if !exists || h.PushedAtUnix >= prev.PushedAtUnix {
				latestByBranch[h.Branch] = h
			}
		}
		if len(latestByBranch) > 0 {
			break
		}
	}
	if len(latestByBranch) == 0 {
		return nil, firstErr
	}
	out := make([]remoteSpaceHead, 0, len(latestByBranch))
	for _, h := range latestByBranch {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Branch < out[j].Branch })
	return out, nil
}

func parseLookupAnswerSpaceHeads(raw []byte, expectedShardDomain string) []remoteSpaceHead {
	var env struct {
		Type    string `json:"type"`
		Outputs []struct {
			Beef        []byte `json:"beef"`
			OutputIndex uint32 `json:"outputIndex"`
		} `json:"outputs"`
		Result []struct {
			// Canonical ls_nektar bstack.MarketEvent JSON wire fields:
			Vout    uint32               `json:"vout"`
			BEEF    []byte               `json:"beef"`
			Payload bstack.MarketPayload `json:"payload"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil
	}
	var out []remoteSpaceHead
	tryPayload := func(p bstack.MarketPayload) {
		if p.Kind != bstack.KindLawBookRelease {
			return
		}
		sr, err := bstack.DecodeLawBookReleasePayload(p.Body)
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "git-remote-nektar: decode release: %v\n", err)
			return
		}
		r := sr.Release
		if !strings.EqualFold(strings.TrimSpace(r.Shard), expectedShardDomain) {
			return
		}
		if err := bstack.VerifyArtifactRaw(r.Pub, sr.Sig, r.DomainTag(), sr.RawCBOR); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "git-remote-nektar: verify release sig: %v\n", err)
			return
		}
		if r.Exp > 0 && time.Now().UnixMilli() > r.Exp {
			_, _ = fmt.Fprintf(os.Stderr, "git-remote-nektar: release %s expired at %d\n", r.ReleaseID, r.Exp)
			return
		}
		rootHex := strings.ToLower(strings.TrimSpace(r.BstoreHashHex))
		if len(rootHex) != 64 {
			rootHex = strings.ToLower(strings.TrimSpace(r.RulesRoot))
		}
		if len(rootHex) != 64 {
			return
		}
		branch := "main"
		srcHub := ""
		pushedAt := int64(0)
		for _, pair := range r.Extra {
			k, ok := pair.Key.(uint64)
			if !ok {
				continue
			}
			switch k {
			case extKeyGitBranch:
				if s, ok := pair.Val.(string); ok && strings.TrimSpace(s) != "" {
					branch = strings.TrimSpace(s)
				}
			case extKeyGitSourceHub:
				if s, ok := pair.Val.(string); ok {
					srcHub = strings.TrimRight(strings.TrimSpace(s), "/")
				}
			case extKeyGitPushedAtUnix:
				switch v := pair.Val.(type) {
				case uint64:
					pushedAt = int64(v)
				case int64:
					pushedAt = v
				}
			}
		}
		out = append(out, remoteSpaceHead{
			Branch:       branch,
			ChirpRootHex: rootHex,
			ZipSHA256Hex: strings.ToLower(strings.TrimSpace(r.ABoxRoot)),
			SourceHubURL: srcHub,
			PublisherPub: strings.ToLower(strings.TrimSpace(r.Pub)),
			PushedAtUnix: pushedAt,
		})
	}
	extractFromBEEF := func(beef []byte, outIdx int) {
		parsedBeef, tx, err := bstack.ParseCarrierBEEF(beef)
		if err != nil || parsedBeef == nil || tx == nil {
			_, _ = fmt.Fprintf(os.Stderr, "git-remote-nektar: parse carrier BEEF: %v\n", err)
			return
		}
		if tx.MerklePath != nil {
			if _, mErr := tx.MerklePath.ComputeRoot(tx.TxID()); mErr != nil {
				_, _ = fmt.Fprintf(os.Stderr, "git-remote-nektar: invalid BEEF MerklePath (BUMP): %v\n", mErr)
				return
			}
		}
		if c, cErr := carrier.Decode(tx, bstack.ClassifyNkt1); cErr == nil && c != nil {
			if p, pErr := bstack.DecodePayload(c.Payload); pErr == nil {
				tryPayload(p)
				return
			} else {
				_, _ = fmt.Fprintf(os.Stderr, "git-remote-nektar: decode carrier payload: %v\n", pErr)
			}
		} else {
			_, _ = fmt.Fprintf(os.Stderr, "git-remote-nektar: carrier.Decode: %v\n", cErr)
		}
		if outIdx >= 0 && outIdx < len(tx.Outputs) {
			if p, ok, _ := bstack.ExtractMarketPayload(tx.Outputs[outIdx].LockingScript); ok {
				tryPayload(p)
				return
			}
		}
		for _, txOut := range tx.Outputs {
			if p, ok, _ := bstack.ExtractMarketPayload(txOut.LockingScript); ok {
				tryPayload(p)
			}
		}
	}
	for _, o := range env.Outputs {
		if len(o.Beef) == 0 {
			continue
		}
		extractFromBEEF(o.Beef, int(o.OutputIndex))
	}
	for _, item := range env.Result {
		if len(item.BEEF) > 0 {
			extractFromBEEF(item.BEEF, int(item.Vout))
		} else if len(item.Payload.Body) > 0 {
			tryPayload(item.Payload)
		}
	}
	return out
}

func fetchVerifiedChirpBytes(ctx context.Context, hc *http.Client, hubs []string, rootHex string) ([]byte, error) {
	rootBytes, err := hex.DecodeString(strings.TrimSpace(rootHex))
	if err != nil || len(rootBytes) != 32 {
		return nil, fmt.Errorf("invalid 32-byte CHIRP root %q", rootHex)
	}
	var rootHash [32]byte
	copy(rootHash[:], rootBytes)

	held := make(map[[32]byte][]byte)
	closure, err := chirp.Verify(rootHash, func(h [32]byte) ([]byte, error) {
		if b, ok := held[h]; ok {
			return b, nil
		}
		var lastErr error
		seen := make(map[string]bool)
		for _, base := range hubs {
			u := strings.TrimRight(strings.TrimSpace(base), "/")
			if u == "" || seen[u] {
				continue
			}
			seen[u] = true
			raw, fErr := bstack.FetchChirpObject(ctx, hc, u, rootHash, h)
			if fErr == nil {
				held[h] = raw
				return raw, nil
			}
			lastErr = fErr
		}
		if lastErr == nil {
			lastErr = errors.New("no candidate hub URLs")
		}
		return nil, lastErr
	}, bstack.DefaultChirpLimits())
	if err != nil {
		return nil, fmt.Errorf("verify CHIRP closure: %w", err)
	}
	var out []byte
	for _, ref := range closure.Blobs {
		b, ok := held[ref.Hash]
		if !ok {
			return nil, errors.New("missing blob in verified CHIRP closure")
		}
		if len(out)+len(b) > bstack.MaxChirpTotalBytes {
			return nil, fmt.Errorf("reassembled CHIRP archive exceeds %d bytes", bstack.MaxChirpTotalBytes)
		}
		out = append(out, b...)
	}
	return out, nil
}

func importVerifiedArchiveIntoLocalSpace(
	ctx context.Context,
	app *service.App,
	space, branch string,
	rawPacket []byte,
	expectedOwnerPub string,
) error {
	if !memrepo.IsMemoryPacketBytes(rawPacket) {
		return errors.New("gitremote: unsupported or legacy payload (only nektar-memory-packet is accepted)")
	}
	if strings.TrimSpace(expectedOwnerPub) != "" {
		pkt, _, err := app.Engine.InspectMemoryPacket(ctx, rawPacket)
		if err != nil || pkt == nil {
			return fmt.Errorf("gitremote: inspect MemoryPacket failed: %w", err)
		}
		if !strings.EqualFold(strings.TrimSpace(pkt.OwnerPub), strings.TrimSpace(expectedOwnerPub)) {
			return fmt.Errorf("gitremote: packet owner %s does not match pinned NEKTAR_REMOTE_OWNER_PUB", pkt.OwnerPub)
		}
	}
	if _, err := app.Engine.ImportMemoryPacket(ctx, rawPacket, space, branch, true, nil); err != nil {
		return fmt.Errorf("gitremote: import MemoryPacket: %w", err)
	}
	return nil
}

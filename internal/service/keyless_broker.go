package service

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/eventbus"
	"github.com/kryptokrates/nektar-core/ipc"
	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/receipt"
	"github.com/kryptokrates/nektar-core/signer"
	"github.com/kryptokrates/nektar-core/store"

	"github.com/kryptokrates/nektar-memory/internal/extract"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

func maybeOpenKeylessApp(ctx context.Context, cfg Config, dataDir, netName string, db *store.DB, idx *memindex.Index) (*App, bool, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.CustodyMode))
	if mode == "" {
		mode = strings.ToLower(strings.TrimSpace(os.Getenv("NEKTAR_CUSTODY_MODE")))
	}
	if mode != string(memengine.CustodyKeylessBroker) {
		return nil, false, nil
	}
	ep := strings.TrimSpace(cfg.SignerEndpoint)
	if ep == "" {
		ep = strings.TrimSpace(os.Getenv("NEKTAR_SIGNER_ENDPOINT"))
	}
	rs, err := dialRemoteSigner(ctx, ep)
	if err != nil {
		return nil, false, err
	}
	kr, err := rs.MintWorkingMemoryKeyRing(ctx, collectKeylessShards(db)...)
	if err != nil {
		return nil, false, err
	}
	eng, err := memengine.NewKeyless(db, nil, kr, rs, memengine.Config{
		VerifyBaseURL: strings.TrimSpace(cfg.VerifyBaseURL),
		ModelID:       receipt.ModelIdentity{Kind: "local", Provider: "nektar-memory", Release: "v0.1"},
	})
	if err != nil {
		return nil, false, fmt.Errorf("service: open keyless memengine: %w", err)
	}
	return &App{
		DataDir: dataDir,
		Network: netName,
		DB:      db,
		Engine:  eng,
		Index:   idx,
		Grace:   extract.NewGraceQueue(extract.AutoCaptureUndoGraceWindow),
		Bus:     eventbus.New(),
	}, true, nil
}

// remoteSignerClient implements memengine.RemoteSigner over peer-authenticated local IPC
// (zero wallet private keys or Locked Vault access inside nektar-memory).
type remoteSignerClient struct {
	endpoint string
	httpCli  *http.Client
	idPub    string
	signPub  string
}

func dialRemoteSigner(ctx context.Context, endpoint string) (*remoteSignerClient, error) {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		return nil, errors.New("service: NEKTAR_SIGNER_ENDPOINT is required in keyless-broker custody mode")
	}
	cli := ipc.DialHTTPClient(ep, 5*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://nektar-signer/signer/v1/info", nil)
	if err != nil {
		return nil, err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("service: dial nektar-signer %q: %w", ep, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("service: nektar-signer rejected info probe (HTTP %d)", resp.StatusCode)
	}
	var out struct {
		OK          bool   `json:"ok"`
		IdentityPub string `json:"identityPub"`
		SigningPub  string `json:"signingPub"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || !out.OK {
		return nil, errors.New("service: invalid nektar-signer info response")
	}
	return &remoteSignerClient{
		endpoint: ep,
		httpCli:  cli,
		idPub:    out.IdentityPub,
		signPub:  out.SigningPub,
	}, nil
}

func (c *remoteSignerClient) IdentityPubHex() string { return c.idPub }

func (c *remoteSignerClient) SigningPubKeyHex(context.Context) (string, error) {
	return c.signPub, nil
}

func (c *remoteSignerClient) SignDigest(ctx context.Context, digest32 []byte) (string, string, error) {
	raw, _ := json.Marshal(signer.SignDigestRequest{DigestHex: fmt.Sprintf("%x", digest32)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://nektar-signer/signer/v1/sign-digest", bytes.NewReader(raw))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		OK     bool   `json:"ok"`
		SigHex string `json:"sigHex"`
		PubHex string `json:"pubHex"`
		Error  string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || !out.OK {
		return "", "", fmt.Errorf("service: remote SignDigest failed: %s", out.Error)
	}
	return out.SigHex, out.PubHex, nil
}

func collectKeylessShards(db *store.DB) []string {
	seen := map[string]bool{"default": true}
	out := []string{"default"}
	if db == nil {
		return out
	}
	if names, err := db.ListShards(); err == nil {
		for _, n := range names {
			s := strings.TrimSpace(n)
			if s == "" || strings.HasPrefix(s, "__") || seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func (c *remoteSignerClient) postJSON(ctx context.Context, path string, body, out any) (int, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://nektar-signer"+path, bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode, json.NewDecoder(resp.Body).Decode(out)
}

func (c *remoteSignerClient) SealFragment(ctx context.Context, in lattice.GGMSealInput) (*lattice.SealedEnvelope, error) {
	var out struct {
		OK       bool                    `json:"ok"`
		Envelope *lattice.SealedEnvelope `json:"envelope"`
		Error    string                  `json:"error"`
	}
	code, err := c.postJSON(ctx, "/signer/v1/seal-fragment", signer.SealFragmentRequest{
		Shard:        in.Shard,
		Level:        in.Level,
		Domain:       in.Domain,
		SealContext:  in.SealContext,
		ContentIDHex: hex.EncodeToString(in.ContentID[:]),
		PlaintextHex: hex.EncodeToString(in.Plaintext),
	}, &out)
	if err != nil {
		return nil, fmt.Errorf("service: remote SealFragment failed (HTTP %d): %w", code, err)
	}
	if !out.OK || out.Envelope == nil {
		return nil, fmt.Errorf("service: remote SealFragment failed (HTTP %d): %s", code, out.Error)
	}
	return out.Envelope, nil
}

func (c *remoteSignerClient) ComputeTierHMAC(ctx context.Context, shard string, epoch uint64, level int, plaintext []byte) (string, error) {
	var out struct {
		OK      bool   `json:"ok"`
		HMACHex string `json:"hmacHex"`
		Error   string `json:"error"`
	}
	code, err := c.postJSON(ctx, "/signer/v1/tier-hmac", signer.TierHMACRequest{
		Shard:        shard,
		Epoch:        epoch,
		Level:        level,
		PlaintextHex: hex.EncodeToString(plaintext),
	}, &out)
	if err != nil {
		return "", fmt.Errorf("service: remote ComputeTierHMAC failed (HTTP %d): %w", code, err)
	}
	if !out.OK || out.HMACHex == "" {
		return "", fmt.Errorf("service: remote ComputeTierHMAC failed (HTTP %d): %s", code, out.Error)
	}
	return out.HMACHex, nil
}

func (c *remoteSignerClient) BuildManifest(ctx context.Context, shard string, epoch uint64) (*lattice.Manifest, error) {
	u := fmt.Sprintf("http://nektar-signer/signer/v1/manifest?shard=%s&epoch=%d", url.QueryEscape(shard), epoch)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		OK       bool              `json:"ok"`
		Manifest *lattice.Manifest `json:"manifest"`
		Error    string            `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || !out.OK {
		return nil, fmt.Errorf("service: remote BuildManifest failed (HTTP %d): %s", resp.StatusCode, out.Error)
	}
	return out.Manifest, nil
}

func (c *remoteSignerClient) MintWorkingMemoryKeyRing(ctx context.Context, shards ...string) (*lattice.KeyRing, error) {
	if len(shards) == 0 {
		shards = []string{"default"}
	}
	grants := make([]lattice.KeyRingGrantRequest, 0, len(shards))
	for _, sh := range shards {
		grants = append(grants, lattice.KeyRingGrantRequest{
			Shard:        sh,
			AllowedTiers: []int{0, 25}, // Strictly Public & Working Memory — never Locked Vault (80)!
			MinEpoch:     0,
			MaxEpoch:     64,
		})
	}
	body := signer.MintKeyRingRequest{
		Request: lattice.KeyRingRequest{
			ExpiresAt: time.Now().Add(24 * time.Hour).Unix(),
			Grants:    grants,
		},
	}
	var out struct {
		OK      bool             `json:"ok"`
		KeyRing *lattice.KeyRing `json:"keyRing"`
		Error   string           `json:"error"`
	}
	code, err := c.postJSON(ctx, "/signer/v1/mint-keyring", body, &out)
	if err != nil {
		return nil, fmt.Errorf("service: remote MintWorkingMemoryKeyRing failed (HTTP %d): %w", code, err)
	}
	if !out.OK || out.KeyRing == nil {
		return nil, fmt.Errorf("service: remote MintWorkingMemoryKeyRing failed (HTTP %d): %s", code, out.Error)
	}
	return out.KeyRing, nil
}

package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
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
	kr, err := rs.MintWorkingMemoryKeyRing(ctx)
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

func (c *remoteSignerClient) MintWorkingMemoryKeyRing(ctx context.Context) (*lattice.KeyRing, error) {
	body := signer.MintKeyRingRequest{
		Request: lattice.KeyRingRequest{
			ExpiresAt: time.Now().Add(24 * time.Hour).Unix(),
			Grants: []lattice.KeyRingGrantRequest{{
				Shard:        "default",
				AllowedTiers: []int{0, 25}, // Strictly Public & Working Memory — never Locked Vault (80)!
				MinEpoch:     0,
				MaxEpoch:     64,
			}},
		},
	}
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://nektar-signer/signer/v1/mint-keyring", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		OK      bool             `json:"ok"`
		KeyRing *lattice.KeyRing `json:"keyRing"`
		Error   string           `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || !out.OK || out.KeyRing == nil {
		return nil, fmt.Errorf("service: remote MintWorkingMemoryKeyRing failed (HTTP %d): %s", resp.StatusCode, out.Error)
	}
	return out.KeyRing, nil
}

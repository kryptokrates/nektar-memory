package uisurface

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/sysutil"
)

// PairedOriginEntry stores an operator-approved loopback web origin for parameterless UI pairing.
type PairedOriginEntry struct {
	Origin     string `json:"origin"`
	PairCode   string `json:"pairCode"`
	ApprovedAt int64  `json:"approvedAt"`
}

// PairedOriginsFile persists approved loopback UI origins under <dataDir>/allowed-ui-origins.json.
type PairedOriginsFile struct {
	Origins map[string]PairedOriginEntry `json:"origins"`
}

// NormalizeLoopbackOrigin validates and canonicalizes an http(s) loopback origin URL.
func NormalizeLoopbackOrigin(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("valid http(s) origin required (e.g. http://localhost:3000)")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return "", errors.New("only loopback web origins (localhost / 127.0.0.1) may be paired")
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host), nil
}

// LoadPairedOrigins reads the persisted UI pairing registry for dataDir.
func LoadPairedOrigins(dataDir string) PairedOriginsFile {
	out := PairedOriginsFile{Origins: map[string]PairedOriginEntry{}}
	if strings.TrimSpace(dataDir) == "" {
		return out
	}
	raw, err := os.ReadFile(filepath.Join(dataDir, "allowed-ui-origins.json")) //nolint:gosec // local paired origin registry
	if err == nil {
		_ = json.Unmarshal(raw, &out)
	}
	if out.Origins == nil {
		out.Origins = map[string]PairedOriginEntry{}
	}
	return out
}

// SavePairedOrigins writes the updated UI pairing registry to dataDir with 0600 ACLs.
func SavePairedOrigins(dataDir string, f PairedOriginsFile) error {
	if strings.TrimSpace(dataDir) == "" {
		return errors.New("data directory unavailable")
	}
	p := filepath.Join(dataDir, "allowed-ui-origins.json")
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(p, append(raw, '\n'), 0o600); err != nil { //nolint:gosec // local paired origin registry
		return err
	}
	_ = sysutil.HardenSecretFileACL(p)
	return nil
}

// ApproveUIOrigin records a new random pair code for a validated loopback origin.
func ApproveUIOrigin(dataDir, rawOrigin string) (string, string, error) {
	norm, err := NormalizeLoopbackOrigin(rawOrigin)
	if err != nil {
		return "", "", err
	}
	codeBuf := make([]byte, 6)
	_, _ = rand.Read(codeBuf)
	code := strings.ToUpper(hex.EncodeToString(codeBuf))
	f := LoadPairedOrigins(dataDir)
	f.Origins[norm] = PairedOriginEntry{Origin: norm, PairCode: code, ApprovedAt: time.Now().Unix()}
	if err := SavePairedOrigins(dataDir, f); err != nil {
		return "", "", err
	}
	return norm, code, nil
}

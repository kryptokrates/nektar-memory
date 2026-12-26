package fraglaw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/lattice"
	"github.com/kryptokrates/nektar-memory/internal/fragstore"
)

func resolveSimulationKeyRing(ctx context.Context, env Env, req ViewAsRequest) (*lattice.KeyRing, string, error) {
	if req.KeyRing != nil {
		return resolveInlineSimulationKeyRing(ctx, env, req.KeyRing)
	}
	cr := strings.ToLower(strings.TrimSpace(req.ClearanceRoot))
	if cr == "" || env.DB == nil {
		return nil, "", errors.New("service: clearanceRoot or keyRing required for keyring view simulation")
	}
	m, found, denied := findActiveIssuedKeyRing(ctx, env, cr)
	if denied != "" {
		return nil, denied, nil
	}
	if !found {
		return nil, "", fmt.Errorf("service: Clearance KeyRing %q not found", cr)
	}
	var zones, doms []string
	_ = json.Unmarshal([]byte(m.AllowedZones), &zones)
	_ = json.Unmarshal([]byte(m.Domains), &doms)
	pubOnly := len(zones) == 1 && strings.EqualFold(zones[0], "Public")
	minted, err := IssueScopedBrainKeyRing(ctx, env, ScopedBrainKeyRingInput{
		Space: m.Space, PublicOnly: pubOnly, AllowedDomains: doms,
		MinEpoch: m.MinEpoch, MaxEpoch: m.MaxEpoch, ExpiresAt: m.ExpiresUnix,
	}, false, "")
	if err != nil {
		return nil, "", err
	}
	return minted, "", nil
}

func resolveInlineSimulationKeyRing(ctx context.Context, env Env, kr *lattice.KeyRing) (*lattice.KeyRing, string, error) {
	if !isSimulationKeyRingSignatureValid(kr) {
		return nil, "KeyRing expired or invalid signature", nil
	}
	if denied := checkIssuedKeyRingStatus(ctx, env, kr.ClearanceRoot); denied != "" {
		return nil, denied, nil
	}
	return kr, "", nil
}

func findActiveIssuedKeyRing(ctx context.Context, env Env, cr string) (fragstore.IssuedKeyRingMeta, bool, string) {
	nowUnix := time.Now().Unix()
	for _, m := range fragstore.ListIssuedKeyRings(ctx, env.DB, "") {
		if !strings.EqualFold(m.ClearanceRoot, cr) {
			continue
		}
		if denied := issuedKeyRingDeniedReason(m, nowUnix); denied != "" {
			return m, true, denied
		}
		return m, true, ""
	}
	return fragstore.IssuedKeyRingMeta{}, false, ""
}

func checkIssuedKeyRingStatus(ctx context.Context, env Env, clearanceRoot string) string {
	cr := strings.TrimSpace(clearanceRoot)
	if env.DB == nil || cr == "" {
		return ""
	}
	_, _, denied := findActiveIssuedKeyRing(ctx, env, cr)
	return denied
}

func issuedKeyRingDeniedReason(m fragstore.IssuedKeyRingMeta, nowUnix int64) string {
	if m.RevokedUnix > 0 {
		return "Revoked Clearance KeyRing (ERR_CREDENTIAL_REVOKED)"
	}
	if m.ExpiresUnix > 0 && nowUnix > m.ExpiresUnix {
		return "Expired Clearance KeyRing"
	}
	return ""
}

func isSimulationKeyRingSignatureValid(kr *lattice.KeyRing) bool {
	return lattice.VerifyKeyRingSignatureAt(kr, "", time.Now().Unix()) == nil
}

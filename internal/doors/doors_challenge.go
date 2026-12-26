package doors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/core"
)

const (
	doorOTPDomainV1 = "nektar:door-otp:v1"
	// DoorUnlockChallengeMaxSkewSec bounds HTTP caller ECDSA challenges against replay.
	DoorUnlockChallengeMaxSkewSec = 300
	doorUnlockChallengeDomainV1   = "nektar:door-unlock:v1"
)

// BuildDoorUnlockChallengeDigest builds the canonical 32-byte digest signed by a remote Door caller.
func BuildDoorUnlockChallengeDigest(space, vault, doorName string, tsUnix int64) []byte {
	sp := strings.ToLower(strings.TrimSpace(space))
	vt := normVaultName(vault)
	if sp == "" {
		sp = vt
	}
	ident := core.NormalizeDoorIdentifier(doorName)
	sum := sha256.Sum256(core.Concat(
		[]byte(doorUnlockChallengeDomainV1),
		core.Field([]byte(sp)),
		core.Field([]byte(vt)),
		core.Field([]byte(ident)),
		core.U64LE(uint64(tsUnix)), // #nosec G115 -- guarded positive unix timestamp
	))
	return sum[:]
}

// DoorCallerChallenge carries a signed HTTP unlock challenge payload.
type DoorCallerChallenge struct {
	CallerPubHex string
	Space        string
	Vault        string
	DoorName     string
	TsUnix       int64
	SigHex       string
	NowUnix      int64
}

// VerifyDoorCallerChallenge verifies that callerPubHex signed a fresh (<=300s skew) Door unlock request.
func VerifyDoorCallerChallenge(ch DoorCallerChallenge) error {
	pub := strings.ToLower(strings.TrimSpace(ch.CallerPubHex))
	if pub == "" {
		return fmt.Errorf("%w: empty callerPubHex", ErrDeviceRevokedOrUnauthorized)
	}
	if ch.TsUnix <= 0 {
		return fmt.Errorf("%w: positive callerChallengeTs required", ErrDeviceRevokedOrUnauthorized)
	}
	nowUnix := ch.NowUnix
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	skew := nowUnix - ch.TsUnix
	if skew < 0 {
		skew = -skew
	}
	if skew > DoorUnlockChallengeMaxSkewSec {
		return fmt.Errorf("%w: caller challenge expired or skewed (%ds > %ds)", ErrDeviceRevokedOrUnauthorized, skew, DoorUnlockChallengeMaxSkewSec)
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(ch.SigHex))
	if err != nil || len(sigBytes) == 0 {
		return fmt.Errorf("%w: invalid callerChallengeSig hex", ErrDeviceRevokedOrUnauthorized)
	}
	digest := BuildDoorUnlockChallengeDigest(ch.Space, ch.Vault, ch.DoorName, ch.TsUnix)
	if err := core.FastVerifyStrictBytes(pub, sigBytes, digest); err != nil {
		return fmt.Errorf("%w: caller challenge signature rejected: %w", ErrDeviceRevokedOrUnauthorized, err)
	}
	return nil
}

// IssueOwnerOTPTicket signs a single-use, time-bounded `nktotp1.<expires>.<nonce>.<sigHex>` Owner OTP ticket
// for a crown-jewel Top Door using the node's BRC-100 provenance key (`Protocol: "nektar provenance"`).
func (m *Manager) IssueOwnerOTPTicket(ctx context.Context, space, vault, doorName string, ttl time.Duration, nonceHex string) (string, int64, error) {
	if m == nil || m.port == nil {
		return "", 0, errors.New("doors: BRC-100 port unavailable for OTP signing")
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	expUnix := time.Now().Add(ttl).Unix()
	sp := strings.ToLower(strings.TrimSpace(space))
	if sp == "" {
		sp = normVaultName(vault)
	}
	vt := normVaultName(vault)
	ident := core.NormalizeDoorIdentifier(doorName)
	if ident == "" {
		return "", 0, errors.New("doors: valid door name required for OTP")
	}
	digest := sha256.Sum256(core.Concat(
		[]byte(doorOTPDomainV1),
		core.Field([]byte(sp)),
		core.Field([]byte(vt)),
		core.Field([]byte(ident)),
		core.Field([]byte(strings.TrimSpace(nonceHex))),
		core.U64LE(uint64(expUnix)), // #nosec G115 -- positive unix expiry
	))
	sigDER, err := m.port.SignDigest(ctx, digest[:])
	if err != nil {
		return "", 0, err
	}
	return fmt.Sprintf("nktotp1.%d.%s.%s", expUnix, nonceHex, strings.ToLower(hex.EncodeToString(sigDER))), expUnix, nil
}

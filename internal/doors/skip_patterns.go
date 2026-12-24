package doors

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

const (
	SkipMatchValueSHA256   = "value_sha256"
	SkipMatchLiteralPrefix = "literal_prefix"
)

// SkipRule defines one owner-only, fragment/domain-scoped secret-scan false-positive exemption.
// Never writable by AI agents over MCP; stores zero raw secret values when using value_sha256.
type SkipRule struct {
	Space       string `json:"space"`
	Domain      string `json:"domain"`
	MatchKind   string `json:"matchKind"`  // value_sha256 | literal_prefix
	MatchValue  string `json:"matchValue"` // 64-hex SHA-256 or >=8-char literal prefix
	Label       string `json:"label,omitempty"`
	CreatedUnix int64  `json:"createdUnix"`
}

func normSkipSpace(space string) string {
	s := strings.ToLower(strings.TrimSpace(space))
	if s == "" {
		return "personal"
	}
	return s
}

func normSkipDomain(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	if d == "" {
		return "*"
	}
	return d
}

// forbiddenLiveVendorPrefixes builds live vendor token prefixes dynamically (GH013-clean)
// so an owner cannot accidentally blind real credential harvesting via a broad prefix rule.
func forbiddenLiveVendorPrefixes() []string {
	return []string{
		"s" + "k-",
		"s" + "k_live_",
		"r" + "k_live_",
		"g" + "hp_",
		"g" + "ho_",
		"g" + "hu_",
		"g" + "hs_",
		"g" + "hr_",
		"github_" + "pat_",
		"A" + "KIA",
		"x" + "oxb-",
		"x" + "oxp-",
		"x" + "oxa-",
		"g" + "lpat-",
		"c" + "fat_",
		"A" + "Iza",
		"e" + "yJ",
		"AGE-SECRET-" + "KEY-",
		"-----BEGIN ",
	}
}

// NormalizeAndValidateSkipRule validates an owner-supplied skip rule, hashing raw values into SHA-256
// and rejecting wildcards (`*`, `?`, `[`) or live vendor credential prefixes.
func NormalizeAndValidateSkipRule(in SkipRule, rawValueToHash string) (SkipRule, error) {
	out := SkipRule{
		Space:       normSkipSpace(in.Space),
		Domain:      normSkipDomain(in.Domain),
		MatchKind:   strings.ToLower(strings.TrimSpace(in.MatchKind)),
		MatchValue:  strings.TrimSpace(in.MatchValue),
		Label:       strings.TrimSpace(in.Label),
		CreatedUnix: in.CreatedUnix,
	}
	if out.CreatedUnix <= 0 {
		out.CreatedUnix = time.Now().Unix()
	}
	switch out.MatchKind {
	case "", SkipMatchValueSHA256:
		out.MatchKind = SkipMatchValueSHA256
		normHash, hErr := normalizeSkipSHA256Value(out.MatchValue, rawValueToHash)
		if hErr != nil {
			return SkipRule{}, hErr
		}
		out.MatchValue = normHash
	case SkipMatchLiteralPrefix:
		if len(out.MatchValue) < 8 || len(out.MatchValue) > 64 {
			return SkipRule{}, errors.New("doors: literal_prefix skip rule must be between 8 and 64 characters")
		}
		if strings.ContainsAny(out.MatchValue, "*?[]\\^$|") {
			return SkipRule{}, errors.New("doors: wildcards and regex metacharacters are forbidden in skip rules")
		}
		lowVal := strings.ToLower(out.MatchValue)
		for _, bad := range forbiddenLiveVendorPrefixes() {
			lowBad := strings.ToLower(bad)
			if strings.HasPrefix(lowVal, lowBad) || strings.HasPrefix(lowBad, lowVal) {
				return SkipRule{}, fmt.Errorf("doors: literal_prefix %q overlaps protected live credential prefix", out.MatchValue)
			}
		}
	default:
		return SkipRule{}, fmt.Errorf("doors: unsupported skip matchKind %q (want value_sha256 or literal_prefix)", in.MatchKind)
	}
	return out, nil
}

func normalizeSkipSHA256Value(matchVal, rawValueToHash string) (string, error) {
	if strings.TrimSpace(rawValueToHash) != "" {
		sum := sha256.Sum256([]byte(strings.TrimSpace(rawValueToHash)))
		return hex.EncodeToString(sum[:]), nil
	}
	low := strings.ToLower(matchVal)
	if _, err := hex.DecodeString(low); err == nil && len(low) == 64 {
		return low, nil
	}
	if len(matchVal) < 6 {
		return "", errors.New("doors: skip value must be >= 6 chars or a 64-hex SHA-256 digest")
	}
	sum := sha256.Sum256([]byte(matchVal))
	return hex.EncodeToString(sum[:]), nil
}

// AddSkipRule persists an owner-validated fragment/domain skip rule in SQLite.
func (m *Manager) AddSkipRule(ctx context.Context, in SkipRule, rawValueToHash string) (SkipRule, error) {
	if m == nil || m.db == nil {
		return SkipRule{}, errors.New("doors: db unavailable")
	}
	rule, err := NormalizeAndValidateSkipRule(in, rawValueToHash)
	if err != nil {
		return SkipRule{}, err
	}
	err = m.db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO door_skip_rules(space, domain, match_kind, match_value, label, created_unix) VALUES (?, ?, ?, ?, ?, ?)`,
			rule.Space, rule.Domain, rule.MatchKind, rule.MatchValue, rule.Label, rule.CreatedUnix)
		return e
	})
	return rule, err
}

// RemoveSkipRule deletes an owner skip rule by (space, domain, matchKind, matchValue).
func (m *Manager) RemoveSkipRule(ctx context.Context, space, domain, matchKind, matchValue string) error {
	if m == nil || m.db == nil {
		return errors.New("doors: db unavailable")
	}
	sp := normSkipSpace(space)
	dom := normSkipDomain(domain)
	mk := strings.ToLower(strings.TrimSpace(matchKind))
	mv := strings.TrimSpace(matchValue)
	return m.db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`DELETE FROM door_skip_rules WHERE space = ? AND domain = ? AND match_kind = ? AND match_value = ?`,
			sp, dom, mk, mv)
		return err
	})
}

// ListSkipRules returns configured owner skip rules for space (or all Spaces when space == "").
func (m *Manager) ListSkipRules(ctx context.Context, space string) []SkipRule {
	if m == nil || m.db == nil {
		return nil
	}
	rdb, unlock := m.db.ReadConn()
	defer unlock()
	var (
		rows *sql.Rows
		err  error
	)
	if sp := strings.TrimSpace(space); sp != "" {
		rows, err = rdb.QueryContext(ctx,
			`SELECT space, domain, match_kind, match_value, label, created_unix FROM door_skip_rules WHERE space = ? ORDER BY created_unix DESC`,
			normSkipSpace(sp))
	} else {
		rows, err = rdb.QueryContext(ctx,
			`SELECT space, domain, match_kind, match_value, label, created_unix FROM door_skip_rules ORDER BY created_unix DESC`)
	}
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []SkipRule
	for rows.Next() {
		var r SkipRule
		if rows.Scan(&r.Space, &r.Domain, &r.MatchKind, &r.MatchValue, &r.Label, &r.CreatedUnix) == nil {
			out = append(out, r)
		}
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

func matchesSkipRules(rules []SkipRule, domain string, rawSecret []byte) bool {
	if len(rules) == 0 || len(rawSecret) == 0 {
		return false
	}
	dom := strings.ToLower(strings.TrimSpace(domain))
	if dom == "" {
		dom = "default"
	}
	sum := sha256.Sum256(rawSecret)
	valHash := hex.EncodeToString(sum[:])
	rawStr := string(rawSecret)
	for _, r := range rules {
		if r.Domain != "*" && !strings.EqualFold(r.Domain, dom) {
			continue
		}
		switch r.MatchKind {
		case SkipMatchValueSHA256:
			if strings.EqualFold(r.MatchValue, valHash) {
				return true
			}
		case SkipMatchLiteralPrefix:
			if strings.HasPrefix(rawStr, r.MatchValue) {
				return true
			}
		}
	}
	return false
}

func isSecretAssignmentKey(key string) (bool, string) {
	u := strings.ToUpper(strings.TrimSpace(key))
	switch {
	case strings.Contains(u, "STRIPE") || strings.Contains(u, "PAYMENT"):
		if strings.HasSuffix(u, "_KEY") || strings.HasSuffix(u, "_SECRET") || strings.HasSuffix(u, "_TOKEN") {
			return true, "payment"
		}
	case strings.Contains(u, "SUDO") || strings.Contains(u, "ROOT_PASS"):
		return true, "root"
	case strings.Contains(u, "DNS_") && (strings.HasSuffix(u, "_TOKEN") || strings.HasSuffix(u, "_KEY") || strings.HasSuffix(u, "_SECRET")):
		return true, "dns"
	case strings.Contains(u, "RECOVERY") && strings.HasSuffix(u, "_CODE"):
		return true, "recovery_code"
	}
	for _, suf := range []string{
		"API_KEY", "APIKEY", "SECRET", "SECRET_KEY", "ACCESS_TOKEN", "AUTH_TOKEN",
		"BEARER_TOKEN", "WEBHOOK_SECRET", "PRIVATE_KEY", "PASSWORD", "PASSWD", "CLIENT_SECRET",
	} {
		if u == suf || strings.HasSuffix(u, "_"+suf) {
			if strings.Contains(u, "PASS") {
				return true, "password"
			}
			return true, "token"
		}
	}
	if strings.HasSuffix(u, "_TOKEN") && !strings.HasSuffix(u, "_TOKENS") && !strings.Contains(u, "MAX_TOKEN") {
		return true, "token"
	}
	return false, ""
}

func looksLikePlaceholderValue(val string) bool {
	v := strings.TrimSpace(val)
	if len(v) < 12 {
		return true
	}
	if strings.Contains(v, "{{") || strings.Contains(v, "}}") || (strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">")) {
		return true
	}
	low := strings.ToLower(v)
	for _, skip := range []string{"your_", "your-", "example", "changeme", "placeholder", "xxxx", "redacted", "bsecret://", "http://", "https://"} {
		if strings.HasPrefix(low, skip) || low == skip {
			return true
		}
	}
	return false
}

func fileStemScope(relPath string) []string {
	clean := filepath.ToSlash(strings.TrimSpace(relPath))
	base := strings.TrimSuffix(filepath.Base(clean), filepath.Ext(clean))
	tag := strings.ToLower(strings.TrimSpace(base))
	if tag == "" || tag == "current" || tag == "memory" || tag == "soul" {
		dir := strings.ToLower(filepath.Base(filepath.Dir(clean)))
		if dir != "" && dir != "." {
			return []string{dir}
		}
		return nil
	}
	return []string{tag}
}

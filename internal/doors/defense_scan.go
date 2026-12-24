package doors

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/kryptokrates/nektar-core/core"
)

// MaxUntrustedFragmentBytes caps single untrusted external channel writes against bank-flooding attacks.
const MaxUntrustedFragmentBytes = 64 << 10 // 64 KiB

var reBase64Span = regexp.MustCompile(`[A-Za-z0-9+/_-]{24,}={0,2}`)

// DecodeEmbeddedBase64Payloads deterministically extracts printable UTF-8 payloads hidden inside
// base64 tokens so untrusted channels cannot smuggle encoded prompt injections or credentials.
func DecodeEmbeddedBase64Payloads(text string) []string {
	if len(text) < 24 {
		return nil
	}
	matches := reBase64Span.FindAllString(text, 20)
	if len(matches) == 0 {
		return nil
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	var out []string
	totalBytes := 0
	for _, tok := range matches {
		if len(tok) > 8192 {
			continue
		}
		trimmed := strings.TrimRight(tok, "=")
		for _, enc := range encodings {
			cand := tok
			if enc == base64.RawStdEncoding || enc == base64.RawURLEncoding {
				cand = trimmed
			}
			decoded, err := enc.DecodeString(cand)
			if err != nil || len(decoded) < 12 {
				continue
			}
			if !isMostlyPrintableUTF8(decoded) {
				continue
			}
			totalBytes += len(decoded)
			out = append(out, string(decoded))
			break
		}
		if totalBytes >= 32<<10 || len(out) >= 12 {
			break
		}
	}
	return out
}

func isMostlyPrintableUTF8(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	printable, total := 0, 0
	for _, r := range string(b) {
		total++
		if unicode.IsPrint(r) || r == '\n' || r == '\r' || r == '\t' {
			printable++
		}
	}
	return total > 0 && printable*10 >= total*9
}

// DefenseWebhookConfig configures the opt-in, owner-only 24/7 Memory Defense alert webhook.
type DefenseWebhookConfig struct {
	Enabled    bool   `json:"enabled"`
	URL        string `json:"url"`
	HMACSecret string `json:"hmacSecret,omitempty"`
}

const defenseWebhookKind = "defense-webhook-config"

func (m *Manager) GetDefenseWebhookConfig() DefenseWebhookConfig {
	var cfg DefenseWebhookConfig
	if m == nil || m.db == nil {
		return cfg
	}
	frags, err := m.db.ListFragments("__policies__")
	if err != nil {
		return cfg
	}
	for i := len(frags) - 1; i >= 0; i-- {
		f := frags[i]
		if f.Forgotten || len(f.Data) == 0 {
			continue
		}
		if len(f.Provenance) > 0 {
			if hdpBytes, hErr := hex.DecodeString(strings.TrimSpace(f.HDP)); hErr != nil || len(hdpBytes) != 32 || !core.VerifyHDP(f.Data, f.Provenance, hdpBytes) {
				continue
			}
		}
		var env struct {
			Kind   string `json:"kind"`
			Config struct {
				Enabled       bool   `json:"enabled"`
				URL           string `json:"url"`
				HMACSecret    string `json:"hmacSecret,omitempty"`
				SealedHmacB64 string `json:"sealedHmacB64,omitempty"`
			} `json:"config"`
		}
		if json.Unmarshal(f.Data, &env) != nil || env.Kind != defenseWebhookKind {
			continue
		}
		cfg = DefenseWebhookConfig{Enabled: env.Config.Enabled, URL: env.Config.URL, HMACSecret: env.Config.HMACSecret}
		if env.Config.SealedHmacB64 != "" {
			cfg.HMACSecret = m.unsealDefenseWebhookHMAC(env.Config.SealedHmacB64)
		}
		return cfg
	}
	return cfg
}

func (m *Manager) unsealDefenseWebhookHMAC(sealedB64 string) string {
	if m == nil || m.port == nil {
		return ""
	}
	ct, bErr := base64.StdEncoding.DecodeString(sealedB64)
	if bErr != nil {
		return ""
	}
	pt, decErr := m.port.DecryptAtRest(context.Background(), "defense-webhook", ct)
	if decErr != nil {
		return ""
	}
	out := strings.TrimSpace(string(pt))
	core.ZeroBytes(pt)
	return out
}

func (m *Manager) ValidateDefenseWebhookConfig(cfg DefenseWebhookConfig) (DefenseWebhookConfig, error) {
	cfg.URL = strings.TrimSpace(cfg.URL)
	if cfg.Enabled && cfg.URL == "" {
		return cfg, errors.New("doors: webhook URL is required when enabled")
	}
	if cfg.URL != "" && !strings.HasPrefix(cfg.URL, "https://") && !strings.HasPrefix(cfg.URL, "http://127.0.0.1:") && !strings.HasPrefix(cfg.URL, "http://localhost:") {
		return cfg, errors.New("doors: webhook URL must use https:// (or local loopback http://127.0.0.1)")
	}
	return cfg, nil
}

// DispatchDefenseWebhook sends a secret-free security event to the owner's configured webhook with HMAC-SHA256 signing.
func DispatchDefenseWebhook(ctx context.Context, cfg DefenseWebhookConfig, payload any) error {
	if !cfg.Enabled || strings.TrimSpace(cfg.URL) == "" {
		return nil
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	hc := &http.Client{Timeout: 4 * time.Second}
	var lastErr error
	for attempt := range 2 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(300 * time.Millisecond):
			}
		}
		req, rErr := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(raw))
		if rErr != nil {
			return rErr
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "nektar-memory-defense/1.0")
		if sec := strings.TrimSpace(cfg.HMACSecret); sec != "" {
			mac := hmac.New(sha256.New, []byte(sec))
			_, _ = mac.Write(raw)
			req.Header.Set("X-Nektar-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		}
		resp, dErr := hc.Do(req)
		if dErr != nil {
			lastErr = dErr
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = errors.New("doors: webhook returned non-2xx status")
	}
	return lastErr
}

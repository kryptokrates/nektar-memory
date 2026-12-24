package doors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
)

// HarvestFinding summarizes one secret extracted into `bsecret://` (zero plaintext values ever stored here!).
type HarvestFinding struct {
	Path        string   `json:"path"`
	DoorName    string   `json:"doorName"`
	Kind        string   `json:"kind"`
	Top         bool     `json:"top"`
	Scope       []string `json:"scope,omitempty"`
	Placeholder string   `json:"placeholder"`
	URI         string   `json:"uri,omitempty"`
}

// HarvestReport summarizes a `doors harvest` or `doors import-dir` run.
type HarvestReport struct {
	Vault          string           `json:"vault"`
	DryRun         bool             `json:"dryRun"`
	FilesScanned   int              `json:"filesScanned"`
	FilesModified  int              `json:"filesModified"`
	SecretsVaulted int              `json:"secretsVaulted"`
	Findings       []HarvestFinding `json:"findings"`
}

type secretPatternRule struct {
	id       string
	doorBase string
	kind     string
	re       *regexp.Regexp
}

var (
	rePEMPrivateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reAgeSecretKey  = regexp.MustCompile(`AGE-SECRET-KEY-1[0-9A-Z]{50,}`)
	reURLBasicCreds = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^@\s"'` + "`" + `>{}]{8,})(@[^\s"'` + "`" + `]+)`)
	reBearerToken   = regexp.MustCompile(`(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]{20,})`)
	reKeyValueLine  = regexp.MustCompile(`(?m)^(\s*(?:-\s*)?(?:export\s+)?)([A-Za-z][A-Za-z0-9_]{2,63})(\s*[:=]\s*)(["']?)([^\s"'#` + "`" + `]{12,})(["']?)(\s*)$`)

	vendorTokenPatterns = []secretPatternRule{
		{id: "anthropic", doorBase: "ANTHROPIC_API_KEY", kind: "token", re: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{16,}\b`)},
		{id: "stripe_live", doorBase: "STRIPE_LIVE_KEY", kind: "payment", re: regexp.MustCompile(`\b[sr]k_live_[A-Za-z0-9]{16,}\b`)},
		{id: "openai", doorBase: "OPENAI_API_KEY", kind: "token", re: regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b`)},
		{id: "github_pat", doorBase: "GITHUB_PAT", kind: "token", re: regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,}\b`)},
		{id: "github_tok", doorBase: "GITHUB_TOKEN", kind: "token", re: regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`)},
		{id: "aws_akia", doorBase: "AWS_ACCESS_KEY_ID", kind: "token", re: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
		{id: "slack", doorBase: "SLACK_TOKEN", kind: "token", re: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{16,}\b`)},
		{id: "gitlab", doorBase: "GITLAB_TOKEN", kind: "token", re: regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{16,}\b`)},
		{id: "cloudflare", doorBase: "CLOUDFLARE_API_TOKEN", kind: "dns", re: regexp.MustCompile(`\bcfat_[A-Za-z0-9_-]{20,}\b`)},
		{id: "gcp_api", doorBase: "GOOGLE_API_KEY", kind: "token", re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{30,}\b`)},
		{id: "jwt", doorBase: "JWT_TOKEN", kind: "token", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
	}
)

type harvestState struct {
	ctx        context.Context
	mgr        *Manager
	vault      string
	domain     string
	dryRun     bool
	skipRules  []SkipRule
	valHashMap map[string]string // sha256(secret) -> doorName (dedup identical secrets)
	usedNames  map[string]string // doorName -> sha256(secret)
	findings   []HarvestFinding
}

func newHarvestState(ctx context.Context, mgr *Manager, vault string, dryRun bool) *harvestState {
	return newHarvestStateForDomain(ctx, mgr, vault, "", dryRun)
}

func newHarvestStateForDomain(ctx context.Context, mgr *Manager, vault, domain string, dryRun bool) *harvestState {
	v := normVaultName(vault)
	used := make(map[string]string)
	var skips []SkipRule
	if mgr != nil {
		st := mgr.Status(v)
		for k, de := range st.Doors {
			used[k] = "existing:" + de.ContentID
		}
		skips = mgr.ListSkipRules(ctx, vault)
	}
	return &harvestState{
		ctx:        ctx,
		mgr:        mgr,
		vault:      v,
		domain:     domain,
		dryRun:     dryRun,
		skipRules:  skips,
		valHashMap: make(map[string]string),
		usedNames:  used,
	}
}

var errSecretSkippedByOwnerRule = errors.New("doors: skipped by owner skip rule")

func (hs *harvestState) registerSecret(relPath, preferredBase, kind string, rawSecret []byte) (string, error) {
	if !IsForbiddenSecretPath(relPath) && matchesSkipRules(hs.skipRules, hs.domain, rawSecret) {
		return "", errSecretSkippedByOwnerRule
	}
	sum := sha256.Sum256(rawSecret)
	valHash := hex.EncodeToString(sum[:])
	if existingDoor, ok := hs.valHashMap[valHash]; ok {
		return existingDoor, nil
	}

	base := core.NormalizeDoorIdentifier(preferredBase)
	if base == "" {
		base = "HARVESTED_SECRET"
	}
	doorName := base
	for idx := 2; ; idx++ {
		prevHash, taken := hs.usedNames[doorName]
		if !taken || prevHash == valHash {
			break
		}
		doorName = fmt.Sprintf("%s_%d", base, idx)
	}
	hs.usedNames[doorName] = valHash
	hs.valHashMap[valHash] = doorName

	scopes := fileStemScope(relPath)
	isTop := core.IsTopDoorKind(kind)
	uri := fmt.Sprintf("bsecret://%s/%s", hs.vault, doorName)

	if !hs.dryRun {
		if hs.mgr == nil {
			return "", errors.New("doors: manager required for non-dry-run harvest")
		}
		de, err := hs.mgr.AddDoor(hs.ctx, AddDoorInput{
			Vault: hs.vault,
			Name:  doorName,
			Value: rawSecret,
			Door:  relPath,
			Kind:  kind,
			Scope: scopes,
			Top:   isTop,
			Why:   "auto-harvested from " + relPath,
		})
		if err != nil {
			return "", err
		}
		uri = de.URI
		isTop = de.Top
	}
	hs.findings = append(hs.findings, HarvestFinding{
		Path:        relPath,
		DoorName:    doorName,
		Kind:        kind,
		Top:         isTop,
		Scope:       scopes,
		Placeholder: "{{" + doorName + "}}",
		URI:         uri,
	})
	return doorName, nil
}

// HarvestMarkdownMap scans an in-memory map of `relPath -> content` (`memory/`, `soul/` excluding `soul/evidence.md`,
// and `handoff/`, skipping `> [!LOCK]` blocks and `log/**`), seals detected secrets into `bsecret://`,
// and returns the rewritten map alongside a secret-free `HarvestReport`.
func HarvestMarkdownMap(
	ctx context.Context,
	mgr *Manager,
	vault string,
	files map[string]string,
	dryRun bool,
) (map[string]string, *HarvestReport, error) {
	return HarvestMarkdownMapForDomain(ctx, mgr, vault, "", files, dryRun)
}

// FragmentHarvestInput describes one fragment plaintext to scan for unencrypted secrets.
type FragmentHarvestInput struct {
	Vault  string
	Domain string
	Label  string
	Text   string
	DryRun bool
}

// HarvestFragmentText scans a single fragment's plaintext unconditionally under domain scope
// (ignoring caller-chosen paths and .md extensions) while preserving > [!LOCK] / > [!ONLY-ME]
// callout blocks and owner-only SkipRules.
func HarvestFragmentText(ctx context.Context, mgr *Manager, in FragmentHarvestInput) (string, *HarvestReport, error) {
	hs := newHarvestStateForDomain(ctx, mgr, in.Vault, in.Domain, in.DryRun)
	updated, changed, err := hs.harvestSingleText(strings.TrimSpace(in.Label), in.Text)
	if err != nil {
		return "", nil, err
	}
	modified := 0
	if changed {
		modified = 1
	} else {
		updated = in.Text
	}
	return updated, &HarvestReport{
		Vault:          hs.vault,
		DryRun:         in.DryRun,
		FilesScanned:   1,
		FilesModified:  modified,
		SecretsVaulted: len(hs.findings),
		Findings:       hs.findings,
	}, nil
}

// HarvestMarkdownMapForDomain scans content under fragment/domain scope honoring owner-only SkipRules.
func HarvestMarkdownMapForDomain(
	ctx context.Context,
	mgr *Manager,
	vault, domain string,
	files map[string]string,
	dryRun bool,
) (map[string]string, *HarvestReport, error) {
	hs := newHarvestStateForDomain(ctx, mgr, vault, domain, dryRun)
	rewritten := make(map[string]string)

	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	scanned := 0
	for _, relPath := range paths {
		normRel := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(relPath)), "./")
		low := strings.ToLower(normRel)
		if !shouldHarvestRelPath(low) {
			continue
		}
		scanned++
		updated, changed, err := hs.harvestSingleText(normRel, files[relPath])
		if err != nil {
			return nil, nil, err
		}
		if changed {
			rewritten[normRel] = updated
		}
	}
	return rewritten, &HarvestReport{
		Vault:          hs.vault,
		DryRun:         dryRun,
		FilesScanned:   scanned,
		FilesModified:  len(rewritten),
		SecretsVaulted: len(hs.findings),
		Findings:       hs.findings,
	}, nil
}

func shouldHarvestRelPath(lowSlashPath string) bool {
	if lowSlashPath == "soul/evidence.md" || strings.HasPrefix(lowSlashPath, "log/") || strings.HasPrefix(lowSlashPath, ".git/") {
		return false
	}
	if !strings.HasSuffix(lowSlashPath, ".md") {
		return false
	}
	return strings.HasPrefix(lowSlashPath, "memory/") ||
		strings.HasPrefix(lowSlashPath, "soul/") ||
		strings.HasPrefix(lowSlashPath, "handoff/") ||
		lowSlashPath == "brain.md"
}

func (hs *harvestState) harvestSingleText(relPath, content string) (string, bool, error) {
	// Split out `> [!LOCK]` / `> [!ONLY-ME]` callout blocks so intentionally locked L80 callouts are untouched!
	type segment struct {
		locked bool
		text   string
	}
	hasCRLF := strings.Contains(content, "\r\n")
	norm := strings.ReplaceAll(content, "\r\n", "\n")
	lines := strings.Split(norm, "\n")

	var segs []segment
	var cur []string
	inLock := false
	flush := func(locked bool) {
		if len(cur) > 0 {
			segs = append(segs, segment{locked: locked, text: strings.Join(cur, "\n")})
			cur = nil
		}
	}
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if !inLock && (strings.HasPrefix(t, "> [!LOCK]") || strings.HasPrefix(t, "> [!ONLY-ME]")) {
			flush(false)
			inLock = true
			cur = append(cur, line)
			continue
		}
		if inLock {
			if strings.HasPrefix(t, ">") {
				cur = append(cur, line)
				continue
			}
			flush(true)
			inLock = false
		}
		cur = append(cur, line)
	}
	flush(inLock)

	changedAny := false
	stemPrefix := strings.ToUpper(core.NormalizeDoorIdentifier(strings.TrimSuffix(filepath.Base(relPath), filepath.Ext(relPath))))

	for i := range segs {
		if segs[i].locked {
			continue
		}
		txt := segs[i].text
		var lastErr error

		// 1. Multi-line PEM private keys.
		txt = rePEMPrivateKey.ReplaceAllStringFunc(txt, func(m string) string {
			if lastErr != nil {
				return m
			}
			raw := []byte(m)
			name, err := hs.registerSecret(relPath, stemPrefix+"_PRIVATE_KEY", "ssh_key", raw)
			core.ZeroBytes(raw)
			if errors.Is(err, errSecretSkippedByOwnerRule) {
				return m
			}
			if err != nil {
				lastErr = err
				return m
			}
			changedAny = true
			return "{{" + name + "}}"
		})
		if lastErr != nil {
			return "", false, lastErr
		}

		// 2. Age secret identity keys (`age_identity` -> always Top Door!).
		txt = reAgeSecretKey.ReplaceAllStringFunc(txt, func(m string) string {
			raw := []byte(m)
			name, err := hs.registerSecret(relPath, "AGE_SECRET_KEY", "age_identity", raw)
			core.ZeroBytes(raw)
			if errors.Is(err, errSecretSkippedByOwnerRule) {
				return m
			}
			if err != nil {
				lastErr = err
				return m
			}
			changedAny = true
			return "{{" + name + "}}"
		})
		if lastErr != nil {
			return "", false, lastErr
		}

		// 3. Known vendor API tokens (`sk-ant-*`, `sk_live_*`, `ghp_*`, `AKIA*`, `cfat_*`, etc.).
		for _, rule := range vendorTokenPatterns {
			r := rule
			txt = r.re.ReplaceAllStringFunc(txt, func(m string) string {
				if lastErr != nil {
					return m
				}
				raw := []byte(m)
				name, err := hs.registerSecret(relPath, r.doorBase, r.kind, raw)
				core.ZeroBytes(raw)
				if err != nil {
					lastErr = err
					return m
				}
				changedAny = true
				return "{{" + name + "}}"
			})
			if lastErr != nil {
				return "", false, lastErr
			}
		}

		// 4. URL basic-auth credentials (`scheme://user:password@host` -> `scheme://user:{{DOOR}}@host`).
		txt = reURLBasicCreds.ReplaceAllStringFunc(txt, func(m string) string {
			sub := reURLBasicCreds.FindStringSubmatch(m)
			if len(sub) != 4 || looksLikePlaceholderValue(sub[2]) {
				return m
			}
			raw := []byte(sub[2])
			base := "URL_PASSWORD"
			if stemPrefix != "" {
				base = stemPrefix + "_URL_PASSWORD"
			}
			name, err := hs.registerSecret(relPath, base, "password", raw)
			core.ZeroBytes(raw)
			if errors.Is(err, errSecretSkippedByOwnerRule) {
				return m
			}
			if err != nil {
				lastErr = err
				return m
			}
			changedAny = true
			return sub[1] + "{{" + name + "}}" + sub[3]
		})
		if lastErr != nil {
			return "", false, lastErr
		}

		// 5. `Bearer <token>` headers.
		txt = reBearerToken.ReplaceAllStringFunc(txt, func(m string) string {
			sub := reBearerToken.FindStringSubmatch(m)
			if len(sub) != 3 || looksLikePlaceholderValue(sub[2]) {
				return m
			}
			raw := []byte(sub[2])
			base := "BEARER_TOKEN"
			if stemPrefix != "" {
				base = stemPrefix + "_BEARER_TOKEN"
			}
			name, err := hs.registerSecret(relPath, base, "token", raw)
			core.ZeroBytes(raw)
			if errors.Is(err, errSecretSkippedByOwnerRule) {
				return m
			}
			if err != nil {
				lastErr = err
				return m
			}
			changedAny = true
			return sub[1] + "{{" + name + "}}"
		})
		if lastErr != nil {
			return "", false, lastErr
		}

		// 6. Explicit `KEY=VALUE` / `KEY: VALUE` secret assignments.
		txt = reKeyValueLine.ReplaceAllStringFunc(txt, func(m string) string {
			sub := reKeyValueLine.FindStringSubmatch(m)
			if len(sub) != 8 {
				return m
			}
			keyName := sub[2]
			valStr := sub[5]
			okSecret, kind := isSecretAssignmentKey(keyName)
			if !okSecret || looksLikePlaceholderValue(valStr) {
				return m
			}
			raw := []byte(valStr)
			name, err := hs.registerSecret(relPath, keyName, kind, raw)
			core.ZeroBytes(raw)
			if errors.Is(err, errSecretSkippedByOwnerRule) {
				return m
			}
			if err != nil {
				lastErr = err
				return m
			}
			changedAny = true
			return sub[1] + sub[2] + sub[3] + sub[4] + "{{" + name + "}}" + sub[6] + sub[7]
		})
		if lastErr != nil {
			return "", false, lastErr
		}
		segs[i].text = txt
	}

	if !changedAny {
		return content, false, nil
	}
	parts := make([]string, 0, len(segs))
	for _, s := range segs {
		parts = append(parts, s.text)
	}
	out := strings.Join(parts, "\n")
	if hasCRLF {
		out = strings.ReplaceAll(out, "\n", "\r\n")
	}
	return out, true, nil
}

// HarvestWorkspaceSecrets scans a local Mem-Forever / Nektar brain directory (`memory/`, `soul/` except `soul/evidence.md`,
// `handoff/`), vaults discovered secrets into `bsecret://<vault>/<DOOR_NAME>`, and atomically replaces them with `{{DOOR_NAME}}`.
func HarvestWorkspaceSecrets(
	ctx context.Context,
	mgr *Manager,
	vault, rootDir string,
	relPaths []string,
	dryRun bool,
) (*HarvestReport, error) {
	if strings.TrimSpace(rootDir) == "" {
		rootDir = "."
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, err
	}

	files := make(map[string]string)
	addCandidate := func(fullPath string) {
		rel, rErr := filepath.Rel(absRoot, fullPath)
		if rErr != nil {
			return
		}
		relSlash := filepath.ToSlash(rel)
		if !shouldHarvestRelPath(strings.ToLower(relSlash)) {
			return
		}
		if b, err := os.ReadFile(fullPath); err == nil {
			files[relSlash] = string(b)
		}
	}

	if len(relPaths) > 0 {
		for _, rp := range relPaths {
			target := rp
			if !filepath.IsAbs(target) {
				target = filepath.Join(absRoot, rp)
			}
			info, sErr := os.Stat(target)
			if sErr != nil {
				continue
			}
			if !info.IsDir() {
				addCandidate(target)
			} else {
				_ = filepath.WalkDir(target, func(p string, d os.DirEntry, wErr error) error {
					if wErr == nil && !d.IsDir() {
						addCandidate(p)
					}
					return nil
				})
			}
		}
	} else {
		for _, sub := range []string{"memory", "soul", "handoff"} {
			dir := filepath.Join(absRoot, sub)
			if info, sErr := os.Stat(dir); sErr == nil && info.IsDir() {
				_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, wErr error) error {
					if wErr == nil && !d.IsDir() {
						addCandidate(p)
					}
					return nil
				})
			}
		}
		if bPath := filepath.Join(absRoot, "BRAIN.md"); fileExists(bPath) {
			addCandidate(bPath)
		}
	}

	rewritten, rep, err := HarvestMarkdownMap(ctx, mgr, vault, files, dryRun)
	if err != nil {
		return nil, err
	}
	if !dryRun {
		for relSlash, newContent := range rewritten {
			full := filepath.Join(absRoot, filepath.FromSlash(relSlash))
			tmp := full + ".harvest.tmp"
			if err := os.WriteFile(tmp, []byte(newContent), 0o600); err != nil {
				return nil, err
			}
			if err := os.Rename(tmp, full); err != nil {
				_ = os.Remove(tmp)
				return nil, err
			}
		}
	}
	return rep, nil
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

// ImportSecretsDir imports external `.env` files and SSH/PEM key files from `dirPath` into `bsecret://<vault>/<NAME>`
// without modifying the external source files.
func ImportSecretsDir(
	ctx context.Context,
	mgr *Manager,
	vault, dirPath string,
	scope []string,
	dryRun bool,
) (*HarvestReport, error) {
	hs := newHarvestState(ctx, mgr, vault, dryRun)
	scanned := 0
	err := filepath.WalkDir(dirPath, func(p string, d os.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() {
			return nil
		}
		nameLower := strings.ToLower(d.Name())
		if strings.HasSuffix(nameLower, ".pub") {
			return nil
		}
		isEnv := nameLower == ".env" || strings.HasSuffix(nameLower, ".env")
		isKey := strings.HasPrefix(nameLower, "id_") || strings.HasSuffix(nameLower, ".pem") || strings.HasSuffix(nameLower, ".key")
		if !isEnv && !isKey {
			return nil
		}
		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			return nil
		}
		defer core.ZeroBytes(raw)
		scanned++
		rel, _ := filepath.Rel(dirPath, p)
		relSlash := filepath.ToSlash(rel)

		if isEnv {
			entries, pErr := ParseLedgerEnv(raw)
			if pErr != nil {
				return nil
			}
			keys := make([]string, 0, len(entries))
			for k := range entries {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				val := entries[k]
				_, kind := isSecretAssignmentKey(k)
				if kind == "" {
					kind = "token"
				}
				_, regErr := hs.registerSecret(relSlash, k, kind, val)
				core.ZeroBytes(val)
				if regErr != nil {
					return regErr
				}
			}
			return nil
		}
		// Raw SSH / PEM private key file.
		doorBase := strings.TrimSuffix(d.Name(), filepath.Ext(d.Name())) + "_KEY"
		_, regErr := hs.registerSecret(relSlash, doorBase, "ssh_key", raw)
		return regErr
	})
	if err != nil {
		return nil, err
	}
	if len(scope) > 0 && !dryRun && mgr != nil {
		st := mgr.loadHall(hs.vault)
		for i := range hs.findings {
			if de, ok := st.Doors[hs.findings[i].DoorName]; ok {
				de.Scope = core.SplitScopeTags(strings.Join(scope, ","))
				st.Doors[hs.findings[i].DoorName] = de
				hs.findings[i].Scope = de.Scope
			}
		}
		_ = mgr.saveHall(st)
	}
	return &HarvestReport{
		Vault:          hs.vault,
		DryRun:         dryRun,
		FilesScanned:   scanned,
		FilesModified:  0,
		SecretsVaulted: len(hs.findings),
		Findings:       hs.findings,
	}, nil
}

// DetectHarvestableSecretKinds returns sorted rule labels for any high-confidence unencrypted secrets
// found outside `> [!LOCK]` / `> [!ONLY-ME]` blocks, keeping CheckPushSecretSafety 100% aligned with `doors harvest`.
func DetectHarvestableSecretKinds(cleanedText string) []string {
	found := make(map[string]bool)
	if rePEMPrivateKey.MatchString(cleanedText) {
		found["pem_private_key"] = true
	}
	if reAgeSecretKey.MatchString(cleanedText) {
		found["age_secret_key"] = true
	}
	for _, r := range vendorTokenPatterns {
		if r.re.MatchString(cleanedText) {
			found[r.id] = true
		}
	}
	for _, sub := range reURLBasicCreds.FindAllStringSubmatch(cleanedText, -1) {
		if len(sub) == 4 && !looksLikePlaceholderValue(sub[2]) {
			found["url_basic_auth"] = true
		}
	}
	for _, sub := range reBearerToken.FindAllStringSubmatch(cleanedText, -1) {
		if len(sub) == 3 && !looksLikePlaceholderValue(sub[2]) {
			found["bearer_token"] = true
		}
	}
	for _, sub := range reKeyValueLine.FindAllStringSubmatch(cleanedText, -1) {
		if len(sub) == 8 {
			if ok, _ := isSecretAssignmentKey(sub[2]); ok && !looksLikePlaceholderValue(sub[5]) {
				found["secret_assignment"] = true
			}
		}
	}
	if len(found) == 0 {
		return nil
	}
	out := make([]string, 0, len(found))
	for k := range found {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// MaskKeyTokensForLog replaces high-confidence key-shaped tokens in verbatim user text with
// `{{UNHARVESTED <KIND> <sha8>}}` so raw credentials pasted into chat never land in disk `log/YYYY-MM-DD.md`.
func MaskKeyTokensForLog(text string) (string, int) {
	count := 0
	mask := func(kind, raw string) string {
		count++
		sum := sha256.Sum256([]byte(raw))
		return fmt.Sprintf("{{UNHARVESTED %s %s}}", kind, hex.EncodeToString(sum[:4]))
	}
	out := rePEMPrivateKey.ReplaceAllStringFunc(text, func(m string) string { return mask("PRIVATE_KEY", m) })
	out = reAgeSecretKey.ReplaceAllStringFunc(out, func(m string) string { return mask("AGE_IDENTITY", m) })
	for _, rule := range vendorTokenPatterns {
		r := rule
		out = r.re.ReplaceAllStringFunc(out, func(m string) string { return mask(r.doorBase, m) })
	}
	out = reURLBasicCreds.ReplaceAllStringFunc(out, func(m string) string {
		sub := reURLBasicCreds.FindStringSubmatch(m)
		if len(sub) != 4 || looksLikePlaceholderValue(sub[2]) {
			return m
		}
		return sub[1] + mask("URL_PASSWORD", sub[2]) + sub[3]
	})
	return out, count
}

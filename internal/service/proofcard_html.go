package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/memengine"
)

var reEmbeddedArchiveScript = regexp.MustCompile(`(?s)<script[^>]*id=["']nektar-archive["'][^>]*>\s*([A-Za-z0-9+/=\r\n\t ]+?)\s*</script>`)

// ExtractProofCardArchiveBytes extracts the embedded signed `.zip` archive from a standalone `.proof.html` card.
func ExtractProofCardArchiveBytes(raw []byte) ([]byte, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	m := reEmbeddedArchiveScript.FindSubmatch(raw)
	if len(m) < 2 {
		return nil, false
	}
	cleanB64 := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, string(m[1]))
	if cleanB64 == "" {
		return nil, false
	}
	decoded, err := base64.StdEncoding.DecodeString(cleanB64)
	if err != nil || len(decoded) < 4 || !bytes.HasPrefix(decoded, []byte("PK\x03\x04")) {
		return nil, false
	}
	return decoded, true
}

// FormatProofCardMarkdownSummary formats a concise, copy-ready 5-line Markdown card for GitHub PRs, Slack, or Linear.
func FormatProofCardMarkdownSummary(res *ShareResult, cardFile string) string {
	if res == nil {
		return ""
	}
	fileRef := strings.TrimSpace(cardFile)
	if fileRef == "" {
		fileRef = DefaultProofCardFilename(res)
	}
	ts := time.Unix(res.TimestampUnix, 0).UTC().Format("2006-01-02 15:04 UTC")
	signerShort := res.SignerPub
	if len(signerShort) > 16 {
		signerShort = signerShort[:10] + "…" + signerShort[len(signerShort)-6:]
	}
	var evParts []string
	for _, f := range res.FilesModified {
		evParts = append(evParts, "`"+f+"`")
		if len(evParts) >= 3 {
			break
		}
	}
	for _, v := range res.VerificationRuns {
		if !strings.HasSuffix(strings.ToLower(strings.TrimSpace(v)), "(fail)") {
			evParts = append(evParts, "`"+v+"`")
			break
		}
	}
	if len(evParts) == 0 && len(res.ResearchSteps) > 0 {
		evParts = append(evParts, fmt.Sprintf("%d source(s) checked", len(res.ResearchSteps)))
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "**Verified Agent Work — %s**\n", res.Title)
	if len(evParts) > 0 {
		fmt.Fprintf(&sb, "- **Evidence:** %s\n", strings.Join(evParts, " · "))
	}
	fmt.Fprintf(&sb, "- **Protected locally:** %d secret(s) scrubbed · %d locked block(s) kept on device\n",
		res.SecretsScrubbed, res.LockedBlocksKept)
	if signerShort != "" {
		fmt.Fprintf(&sb, "- **Sealed:** `%s` · %s\n", signerShort, ts)
	}
	fmt.Fprintf(&sb, "- **Verify / Adopt offline:** `nektar adopt %q`\n", filepath.Base(fileRef))
	return strings.TrimSpace(sb.String())
}

// RenderStandaloneProofCardHTML renders a self-contained, zero-server Espresso & Honey HTML Proof Card
// (DE/EN toggleable) with an embedded signed `.zip` archive, live Web Crypto SHA-256 integrity & 1-char tamper test,
// 1-click PR/Slack Markdown copy, 1-click `.zip` download, and offline `nektar-memory adopt` command.
func RenderStandaloneProofCardHTML(res *ShareResult) []byte {
	if res == nil {
		return nil
	}
	ts := time.Unix(res.TimestampUnix, 0).UTC().Format("2006-01-02 15:04 UTC")
	anchorLabelEN := "Signed locally (ready for background timestamp)"
	anchorLabelDE := "Lokal signiert (bereit für Hintergrund-Zeitstempel)"
	if res.Anchored {
		anchorLabelEN = "Anchored & immutable (" + ts + ")"
		anchorLabelDE = "Verankert & unveränderbar (" + ts + ")"
	}
	signerShort := res.SignerPub
	if len(signerShort) > 20 {
		signerShort = signerShort[:12] + "…" + signerShort[len(signerShort)-6:]
	}
	if signerShort == "" {
		signerShort = "local-key"
	}

	cleanMD := strings.TrimSpace(res.SanitizedMarkdown)
	mdSum := sha256.Sum256([]byte(cleanMD))
	mdHashHex := hex.EncodeToString(mdSum[:])

	archiveB64 := ""
	archiveHashHex := ""
	if len(res.ArchiveBytes) > 0 {
		archiveB64 = base64.StdEncoding.EncodeToString(res.ArchiveBytes)
		aSum := sha256.Sum256(res.ArchiveBytes)
		archiveHashHex = hex.EncodeToString(aSum[:])
	}

	defaultFile := DefaultProofCardFilename(res)
	zipFile := strings.TrimSuffix(defaultFile, ".proof.html") + ".zip"
	adoptCmd := fmt.Sprintf("nektar adopt %q", defaultFile)
	verifyCmd := fmt.Sprintf("nektar verify %q", defaultFile)
	prMarkdown := FormatProofCardMarkdownSummary(res, defaultFile)

	var stepsHTML strings.Builder
	for _, s := range res.ResearchSteps {
		fmt.Fprintf(&stepsHTML, `<span class="pill">%s</span>`, html.EscapeString(s))
	}
	for _, f := range res.FilesModified {
		fmt.Fprintf(&stepsHTML, `<span class="pill edit">%s</span>`, html.EscapeString(f))
	}
	for _, v := range res.VerificationRuns {
		if strings.HasSuffix(strings.ToLower(strings.TrimSpace(v)), "(fail)") {
			continue
		}
		fmt.Fprintf(&stepsHTML, `<span class="pill ok">✓ %s</span>`, html.EscapeString(v))
	}

	var privHTML strings.Builder
	for _, p := range res.KeptPrivate {
		fmt.Fprintf(&privHTML, `<li>%s</li>`, html.EscapeString(p.Label))
	}

	whatDone := strings.TrimSpace(res.Outcome)
	if whatDone == "" {
		whatDone = strings.TrimSpace(res.Goal)
	}
	if whatDone == "" {
		whatDone = res.Title
	}
	if firstLine, _, ok := strings.Cut(whatDone, "\n"); ok {
		whatDone = strings.TrimSpace(firstLine)
	}
	if len(whatDone) > 130 {
		whatDone = whatDone[:127] + "…"
	}

	sourcesDE := fmt.Sprintf("%d Quelle(n) geprüft · %d Datei(en) geändert", len(res.ResearchSteps), len(res.FilesModified))
	sourcesEN := fmt.Sprintf("%d source(s) checked · %d file(s) modified", len(res.ResearchSteps), len(res.FilesModified))
	if len(res.FilesModified) > 0 {
		shownFiles := res.FilesModified
		if len(shownFiles) > 2 {
			shownFiles = shownFiles[:2]
		}
		sourcesDE += " (" + strings.Join(shownFiles, ", ") + ")"
		sourcesEN += " (" + strings.Join(shownFiles, ", ") + ")"
	}

	var passedChecks []string
	for _, v := range res.VerificationRuns {
		if !strings.HasSuffix(strings.ToLower(strings.TrimSpace(v)), "(fail)") {
			passedChecks = append(passedChecks, v)
		}
	}
	resultDE := "Verifizierte Lösung gespeichert & sofort wiederverwendbar"
	resultEN := "Verified solution saved & ready for instant reuse"
	if len(passedChecks) > 0 {
		resultDE = "✓ " + passedChecks[0]
		resultEN = "✓ " + passedChecks[0]
		if res.SavedStepsEst > 0 {
			resultDE += fmt.Sprintf(" (~%d Suchschritte gespart)", res.SavedStepsEst)
			resultEN += fmt.Sprintf(" (~%d steps saved on reuse)", res.SavedStepsEst)
		}
	}

	page := fmt.Sprintf(`<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Proof Card · %s</title>
<style>
  :root{--bg:#161312;--card:#221e1d;--deep:#110e0d;--line:rgba(246,241,231,.11);--ink:#f6f1e7;--ink2:#d8cfc2;--mut:#a3998d;--ok:#4ade80;--ok-bg:rgba(74,222,128,.11);--ok-line:rgba(74,222,128,.34);--amber:#f7991b;--bad:#f87171;--bad-bg:rgba(248,113,113,.12);--bad-line:rgba(248,113,113,.38)}
  *{box-sizing:border-box}
  body{margin:0;padding:32px 16px 48px;background:var(--bg);color:var(--ink);font:15px/1.6 system-ui,-apple-system,Segoe UI,sans-serif;display:flex;justify-content:center}
  .card{width:100%%;max-width:720px;background:var(--card);border:1px solid var(--line);border-radius:16px;padding:26px;box-shadow:0 22px 54px rgba(0,0,0,.46)}
  .top{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:14px}
  .status{display:inline-flex;align-items:center;gap:8px;font-weight:600;font-size:13.5px;color:var(--ok)}
  .status.bad{color:var(--bad)}
  .lang-btn{background:transparent;color:var(--mut);border:1px solid var(--line);border-radius:8px;padding:4px 10px;cursor:pointer;font-size:13px}
  h1{font-size:1.4rem;line-height:1.25;margin:0 0 16px;letter-spacing:-.025em}
  .qgrid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-bottom:16px}
  @media(max-width:560px){.qgrid{grid-template-columns:1fr}}
  .qbox{padding:11px 13px;border-radius:10px;background:var(--deep);border:1px solid var(--line)}
  .qk{font-size:11.5px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;color:var(--amber);margin-bottom:3px}
  .qv{font-size:13.5px;color:var(--ink);line-height:1.4;word-break:break-word}
  .sec{padding:14px 0;border-top:1px solid var(--line)}
  .lbl{font-size:13px;font-weight:600;color:var(--mut);margin-bottom:8px}
  .pills{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px}
  .pill{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12.5px;padding:3px 9px;border-radius:6px;background:var(--deep);border:1px solid var(--line);color:var(--ink2)}
  .pill.ok{color:var(--ok);border-color:var(--ok-line)} .pill.edit{color:var(--amber)}
  pre{white-space:pre-wrap;word-break:break-word;font:13px/1.55 ui-monospace,SFMono-Regular,Consolas,monospace;margin:0;padding:12px 14px;background:var(--deep);border:1px solid var(--line);border-radius:10px;color:var(--ink2)}
  pre.bad{border-color:var(--bad-line);color:#fecaca}
  ul{margin:0;padding-left:18px;color:var(--mut);font-size:14px}
  .check-box{padding:12px 14px;border-radius:10px;background:var(--deep);border:1px solid var(--line);font-size:13px;color:var(--ink2);font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
  .check-box.ok{border-color:var(--ok-line);background:var(--ok-bg);color:var(--ok)}
  .check-box.bad{border-color:var(--bad-line);background:var(--bad-bg);color:var(--bad)}
  .actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:18px}
  .btn{display:inline-flex;align-items:center;padding:9px 14px;border-radius:9px;background:var(--amber);color:#161312;font-weight:600;font-size:13.5px;border:0;cursor:pointer}
  .btn-sec{display:inline-flex;align-items:center;padding:9px 13px;border-radius:9px;background:transparent;color:var(--ink2);font-weight:500;font-size:13.5px;border:1px solid var(--line);cursor:pointer}
  .btn-sec:hover{border-color:var(--amber);color:var(--ink)}
  .btn-bad{border-color:var(--bad-line);color:#fca5a5}
  .foot{margin-top:18px;padding-top:12px;border-top:1px solid var(--line);font-size:12.5px;color:var(--mut);display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px}
  .meta{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12.5px;color:var(--mut);margin-top:6px;word-break:break-all}
</style>
</head>
<body>
<article class="card">
  <div class="top">
    <span class="status" id="top-status">● <span data-en="Verified Agent Work · Offline Proof Card" data-de="Überprüfte Agentenarbeit · Offline Proof Card">Überprüfte Agentenarbeit · Offline Proof Card</span></span>
    <button class="lang-btn" id="lang-toggle" type="button">DE / EN</button>
  </div>
  <h1>%s</h1>

  <div class="qgrid">
    <div class="qbox">
      <div class="qk" data-en="1. What was done?" data-de="1. Was wurde getan?">1. Was wurde getan?</div>
      <div class="qv">%s</div>
    </div>
    <div class="qbox">
      <div class="qk" data-en="2. Sources &amp; files" data-de="2. Welche Quellen &amp; Dateien?">2. Welche Quellen &amp; Dateien?</div>
      <div class="qv" data-en="%s" data-de="%s">%s</div>
    </div>
    <div class="qbox">
      <div class="qk" data-en="3. Verified result" data-de="3. Welches Ergebnis?">3. Welches Ergebnis?</div>
      <div class="qv" data-en="%s" data-de="%s">%s</div>
    </div>
    <div class="qbox">
      <div class="qk" data-en="4. When anchored?" data-de="4. Wann verankert?">4. Wann verankert?</div>
      <div class="qv" data-en="%s · %s" data-de="%s · %s">%s · %s</div>
    </div>
  </div>

  <section class="sec">
    <div class="lbl" data-en="Work done and evidence" data-de="Erledigte Arbeit &amp; Belege">Erledigte Arbeit &amp; Belege</div>
    <div class="pills">%s</div>
    <pre id="work-md">%s</pre>
  </section>

  <section class="sec">
    <div class="lbl" data-en="Kept private on author's machine" data-de="Lokal privat geschützt geblieben">Lokal privat geschützt geblieben</div>
    <ul>%s</ul>
  </section>

  <section class="sec">
    <div class="lbl" data-en="Offline integrity check (browser SHA-256)" data-de="Offline-Integritätsprüfung (Browser SHA-256)">Offline-Integritätsprüfung (Browser SHA-256)</div>
    <div class="check-box" id="check-box" data-en="Checking embedded SHA-256 digests locally..." data-de="Prüfe eingebettete SHA-256-Hashes lokal...">Prüfe eingebettete SHA-256-Hashes lokal...</div>
    <div class="meta" data-en="%s · Signer: %s · %s" data-de="%s · Signatur: %s · %s">%s · Signatur: %s · %s</div>
    <div class="meta">CLI full secp256k1 + SPV verify: <code>%s</code></div>
  </section>

  <div class="actions">
    <button class="btn" id="verify-btn" type="button" data-en="Re-verify SHA-256" data-de="SHA-256 prüfen">SHA-256 prüfen</button>
    <button class="btn-sec btn-bad" id="tamper-btn" type="button" data-en="Simulate 1-char tamper" data-de="1 Zeichen manipulieren">1 Zeichen manipulieren</button>
    <button class="btn-sec" id="adopt-btn" type="button" data-en="+ Adopt as Memory" data-de="+ Als Erinnerung übernehmen">+ Als Erinnerung übernehmen</button>
    <button class="btn-sec" id="copy-md-btn" type="button" data-en="Copy for PR / Slack" data-de="Für PR / Slack kopieren">Für PR / Slack kopieren</button>
    <button class="btn-sec" id="dl-zip-btn" type="button" data-en="Download signed .zip" data-de="Signierte .zip laden">Signierte .zip laden</button>
  </div>
  <pre id="cmd-box" hidden style="margin-top:12px"></pre>

  <div class="foot">
    <span data-en="Proves this record was saved and unaltered since its timestamp, never objective real-world truth." data-de="Beweist: genau so gespeichert und seit dem Zeitstempel unverändert, niemals objektive Wahrheit.">Beweist: genau so gespeichert und seit dem Zeitstempel unverändert, niemals objektive Wahrheit.</span>
    <span>nektar · zero-upload offline card</span>
  </div>
</article>

<script id="nektar-archive" type="application/nektar-archive+base64">%s</script>
<script id="nektar-meta" type="application/json">{"mdSha256":"%s","archiveSha256":"%s","zipFile":"%s","adoptCmd":"%s","prMarkdown":"%s"}</script>
<script>
(function(){
  var lang = /^de\b/i.test(navigator.language || '') ? 'de' : 'en';
  var meta = JSON.parse(document.getElementById('nektar-meta').textContent || '{}');
  var mdEl = document.getElementById('work-md');
  var origMD = mdEl.textContent || '';
  var tampered = false;
  var checkBox = document.getElementById('check-box');
  var topStatus = document.getElementById('top-status');
  var tamperBtn = document.getElementById('tamper-btn');
  var cmdBox = document.getElementById('cmd-box');

  function toHex(buf){
    return Array.from(new Uint8Array(buf)).map(function(b){ return b.toString(16).padStart(2,'0'); }).join('');
  }
  function b64ToBytes(b64){
    var bin = atob(b64.replace(/\s+/g,''));
    var arr = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }
  async function runCheck(){
    if (!window.crypto || !crypto.subtle) {
      checkBox.className = 'check-box';
      checkBox.textContent = lang === 'de'
        ? 'Web Crypto nicht verfügbar — prüfe lokal per CLI: ' + meta.adoptCmd
        : 'Web Crypto unavailable — verify locally via CLI: ' + meta.adoptCmd;
      return;
    }
    var t0 = performance.now();
    var mdDigest = toHex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(mdEl.textContent || '')));
    var mdOK = mdDigest === meta.mdSha256;
    var archOK = true;
    var b64 = (document.getElementById('nektar-archive').textContent || '').trim();
    if (b64 && meta.archiveSha256) {
      var zipDigest = toHex(await crypto.subtle.digest('SHA-256', b64ToBytes(b64)));
      archOK = zipDigest === meta.archiveSha256;
    }
    var ms = Math.max(0.1, performance.now() - t0).toFixed(1);
    if (mdOK && archOK) {
      checkBox.className = 'check-box ok';
      topStatus.className = 'status';
      mdEl.className = '';
      checkBox.textContent = lang === 'de'
        ? '✓ SHA-256 intakt (Text + eingebettetes signiertes .zip · ' + ms + ' ms · 100%% offline)'
        : '✓ SHA-256 intact (text + embedded signed .zip · ' + ms + ' ms · 100%% offline)';
    } else {
      checkBox.className = 'check-box bad';
      topStatus.className = 'status bad';
      mdEl.className = 'bad';
      checkBox.textContent = lang === 'de'
        ? '✗ MANIPULATION ERKANNT: SHA-256 stimmt nicht mehr überein (' + mdDigest.slice(0,16) + '… != ' + meta.mdSha256.slice(0,16) + '… · ' + ms + ' ms)'
        : '✗ TAMPERING DETECTED: SHA-256 mismatch (' + mdDigest.slice(0,16) + '… != ' + meta.mdSha256.slice(0,16) + '… · ' + ms + ' ms)';
    }
  }
  function applyLang(){
    document.documentElement.lang = lang;
    document.querySelectorAll('[data-en]').forEach(function(el){
      if (el === checkBox) return;
      el.textContent = el.getAttribute('data-' + lang);
    });
    tamperBtn.textContent = tampered
      ? (lang === 'de' ? 'Original wiederherstellen' : 'Restore original')
      : (lang === 'de' ? '1 Zeichen manipulieren' : 'Simulate 1-char tamper');
    runCheck();
  }
  document.getElementById('lang-toggle').addEventListener('click', function(){
    lang = lang === 'de' ? 'en' : 'de';
    applyLang();
  });
  document.getElementById('verify-btn').addEventListener('click', runCheck);
  tamperBtn.addEventListener('click', function(){
    tampered = !tampered;
    mdEl.textContent = tampered ? origMD + ' [tampered]' : origMD;
    applyLang();
  });
  document.getElementById('adopt-btn').addEventListener('click', function(){
    cmdBox.hidden = false;
    cmdBox.textContent = (lang === 'de' ? '# Offline prüfen & als Erinnerung übernehmen:\n' : '# Verify offline & adopt into your agent memory:\n') + meta.adoptCmd;
    if (navigator.clipboard) navigator.clipboard.writeText(meta.adoptCmd).catch(function(){});
  });
  document.getElementById('copy-md-btn').addEventListener('click', function(){
    cmdBox.hidden = false;
    cmdBox.textContent = meta.prMarkdown;
    if (navigator.clipboard) navigator.clipboard.writeText(meta.prMarkdown).catch(function(){});
  });
  var dlBtn = document.getElementById('dl-zip-btn');
  var rawB64 = (document.getElementById('nektar-archive').textContent || '').trim();
  if (!rawB64) {
    dlBtn.hidden = true;
  } else {
    dlBtn.addEventListener('click', function(){
      var blob = new Blob([b64ToBytes(rawB64)], {type: 'application/zip'});
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = meta.zipFile || 'agent-work.zip';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function(){ URL.revokeObjectURL(url); }, 1000);
    });
  }
  applyLang();
})();
</script>
</body>
</html>`,
		html.EscapeString(res.Title),
		html.EscapeString(res.Title),
		html.EscapeString(whatDone),
		html.EscapeString(sourcesEN), html.EscapeString(sourcesDE), html.EscapeString(sourcesDE),
		html.EscapeString(resultEN), html.EscapeString(resultDE), html.EscapeString(resultDE),
		html.EscapeString(anchorLabelEN), html.EscapeString(ts),
		html.EscapeString(anchorLabelDE), html.EscapeString(ts),
		html.EscapeString(anchorLabelDE), html.EscapeString(ts),
		stepsHTML.String(),
		html.EscapeString(cleanMD),
		privHTML.String(),
		html.EscapeString(anchorLabelEN), html.EscapeString(signerShort), html.EscapeString(ts),
		html.EscapeString(anchorLabelDE), html.EscapeString(signerShort), html.EscapeString(ts),
		html.EscapeString(anchorLabelDE), html.EscapeString(signerShort), html.EscapeString(ts),
		html.EscapeString(verifyCmd),
		archiveB64,
		mdHashHex,
		archiveHashHex,
		escapeJSONString(zipFile),
		escapeJSONString(adoptCmd),
		escapeJSONString(prMarkdown),
	)
	return []byte(page)
}

func escapeJSONString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "<", `\u003c`)
	s = strings.ReplaceAll(s, ">", `\u003e`)
	return s
}

func maskPreviewFilename(title string) string {
	low := strings.ToLower(strings.TrimSpace(title))
	var b strings.Builder
	lastDash := false
	for _, r := range low {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
		if b.Len() >= 36 {
			break
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		return "agent-work"
	}
	return filepath.Base(s)
}

// DefaultProofCardFilename returns a clean `<slug>.proof.html` filename for a ShareResult.
func DefaultProofCardFilename(res *ShareResult) string {
	if res == nil {
		return "agent-work.proof.html"
	}
	return maskPreviewFilename(res.Title) + ".proof.html"
}

// ResolveLatestAutoProofCardPath returns an existing auto-generated `latest.proof.html` path
// for cwd (checking `<gitRoot>/.git/nektar/latest.proof.html` first, then `<dataDir>/proofs/latest.proof.html`).
func ResolveLatestAutoProofCardPath(cwd, dataDir string) string {
	if strings.TrimSpace(cwd) != "" {
		if root := memengine.FindProjectRoot(cwd); root != "" {
			cand := filepath.Join(root, ".git", "nektar", "latest.proof.html")
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				return cand
			}
		}
	}
	if strings.TrimSpace(dataDir) != "" {
		cand := filepath.Join(dataDir, "proofs", "latest.proof.html")
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	return ""
}

// WriteLatestAutoProofCard automatically generates a secret-scrubbed `.proof.html` Proof Card
// whenever an agent work session passes the quality gate, writing it inside `.git/nektar/latest.proof.html`
// (so `git status` stays 100% clean) and `<dataDir>/proofs/latest.proof.html` for 1-click viewing.
func (a *App) WriteLatestAutoProofCard(ctx context.Context, space, sessionID, cwd string) string {
	if a == nil || strings.TrimSpace(sessionID) == "" {
		return ""
	}
	res, err := a.Share(ctx, ShareRequest{
		Space:          space,
		SessionID:      sessionID,
		CWD:            cwd,
		HarvestSecrets: true,
	})
	if err != nil || res == nil {
		return ""
	}
	cardHTML := RenderStandaloneProofCardHTML(res)
	if len(cardHTML) == 0 {
		return ""
	}
	var primaryPath string
	if strings.TrimSpace(cwd) != "" {
		if root := memengine.FindProjectRoot(cwd); root != "" {
			gitDir := filepath.Join(root, ".git")
			if st, gErr := os.Stat(gitDir); gErr == nil && st.IsDir() {
				dir := filepath.Join(gitDir, "nektar")
				if os.MkdirAll(dir, 0o700) == nil {
					dst := filepath.Join(dir, "latest.proof.html")
					if os.WriteFile(dst, cardHTML, 0o600) == nil {
						primaryPath = dst
					}
				}
			}
		}
	}
	if strings.TrimSpace(a.DataDir) != "" {
		dir := filepath.Join(a.DataDir, "proofs")
		if os.MkdirAll(dir, 0o700) == nil {
			dst := filepath.Join(dir, "latest.proof.html")
			if os.WriteFile(dst, cardHTML, 0o600) == nil && primaryPath == "" {
				primaryPath = dst
			}
		}
	}
	return primaryPath
}

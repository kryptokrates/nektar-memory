package spacesync

import (
	"fmt"
	"html"
	"strings"
)

// ProofCardTemplateInput holds pre-formatted strings for rendering a standalone offline `.proof.html` card.
type ProofCardTemplateInput struct {
	Title           string
	TimelineSVG     string
	WhatDone        string
	SourcesEN       string
	SourcesDE       string
	ResultEN        string
	ResultDE        string
	TimestampRowEN  string
	TimestampRowDE  string
	EvidenceSummary string
	CleanMD         string
	PrivateListHTML string
	AnchorLabelEN   string
	AnchorLabelDE   string
	SignerShort     string
	TimestampLabel  string
	VerifyCmd       string
	ArchiveB64      string
	MDHashHex       string
	ArchiveHashHex  string
	ZipFile         string
	AdoptCmd        string
	PRMarkdown      string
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

const proofCardHTMLFmt = `<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Proof Card · %s</title>
<style>
  :root{--bg:#161312;--sheet:#1d1918;--deep:#110e0d;--line:rgba(246,241,231,.11);--line2:rgba(246,241,231,.2);--ink:#f6f1e7;--ink2:#d8cfc2;--mut:#a3998d;--ok:#4ade80;--ok-bg:rgba(74,222,128,.09);--ok-line:rgba(74,222,128,.34);--amber:#f7991b;--bad:#f87171;--bad-bg:rgba(248,113,113,.11);--bad-line:rgba(248,113,113,.38);--t-sm:13.5px;--t-body:15px;--t-h2:18px;--ease:cubic-bezier(.22,1,.36,1)}
  *{box-sizing:border-box}
  body{margin:0;padding:36px 16px 56px;background:var(--bg);color:var(--ink);font:var(--t-body)/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;display:flex;justify-content:center;-webkit-font-smoothing:antialiased}
  .sheet{width:100%%;max-width:760px;background:var(--sheet);border:1px solid var(--line);border-radius:14px;padding:32px 32px 26px;box-shadow:0 24px 60px rgba(0,0,0,.44)}
  @media(max-width:600px){.sheet{padding:22px 18px 20px}}
  .mast{display:flex;justify-content:space-between;align-items:center;gap:12px;padding-bottom:18px;border-bottom:1px solid var(--line)}
  .brand-row{display:flex;align-items:center;gap:10px;font-weight:700;font-size:var(--t-body);letter-spacing:-.02em}
  .brand-dot{width:9px;height:9px;border-radius:50%%;background:var(--ok);transition:background-color 180ms var(--ease)}
  .brand-dot.bad{background:var(--bad)}
  .status-txt{font-weight:500;font-size:var(--t-sm);color:var(--mut)}
  .status-txt.bad{color:var(--bad)}
  .lang-btn{background:transparent;color:var(--mut);border:1px solid var(--line);border-radius:8px;padding:5px 11px;cursor:pointer;font:500 var(--t-sm)/1.2 inherit;transition:color 150ms var(--ease),border-color 150ms var(--ease)}
  .lang-btn:hover{color:var(--ink);border-color:var(--line2)}
  h1{font-size:clamp(1.45rem,2.6vw,1.9rem);line-height:1.22;margin:20px 0 18px;letter-spacing:-.03em;font-weight:700}
  .flow-wrap{padding:12px 14px 10px;background:var(--deep);border:1px solid var(--line);border-radius:10px;margin-bottom:12px;overflow-x:auto}
  .flow-svg{display:block;min-width:520px;height:auto}
  .svg-k{fill:#d8cfc2;font-size:12px;font-weight:600}
  .svg-v{fill:#a3998d;font-size:11.5px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-variant-numeric:tabular-nums}
  .check-bar{padding:10px 14px;border-radius:9px;background:var(--deep);border:1px solid var(--line);font:var(--t-sm)/1.45 ui-monospace,SFMono-Regular,Consolas,monospace;color:var(--ink2);font-variant-numeric:tabular-nums;margin-bottom:20px;transition:border-color 180ms var(--ease),background-color 180ms var(--ease),color 180ms var(--ease)}
  .check-bar.ok{border-color:var(--ok-line);background:var(--ok-bg);color:var(--ok)}
  .check-bar.bad{border-color:var(--bad-line);background:var(--bad-bg);color:var(--bad)}
  .ledger{border-top:1px solid var(--line);margin-bottom:22px}
  .lrow{display:grid;grid-template-columns:205px minmax(0,1fr);gap:16px;padding:12px 0;border-bottom:1px solid var(--line);align-items:baseline}
  @media(max-width:580px){.lrow{grid-template-columns:1fr;gap:3px}}
  .lk{font-size:var(--t-sm);font-weight:600;color:var(--amber)}
  .lv{font-size:var(--t-body);color:var(--ink);word-break:break-word;font-variant-numeric:tabular-nums}
  .seg-bar{display:inline-flex;background:var(--deep);border:1px solid var(--line);border-radius:9px;padding:3px;gap:2px;margin-bottom:14px;flex-wrap:wrap}
  .seg-tab{background:transparent;border:0;color:var(--mut);padding:6px 13px;border-radius:7px;font:500 var(--t-sm)/1.25 inherit;cursor:pointer;transition:background-color 150ms var(--ease),color 150ms var(--ease)}
  .seg-tab.on{background:var(--sheet);color:var(--ink);box-shadow:0 1px 2px rgba(0,0,0,.28)}
  .ev-line{font:var(--t-sm)/1.5 ui-monospace,SFMono-Regular,Consolas,monospace;color:var(--mut);margin-bottom:10px;word-break:break-word}
  pre{white-space:pre-wrap;word-break:break-word;font:var(--t-sm)/1.58 ui-monospace,SFMono-Regular,Consolas,monospace;margin:0;padding:14px 16px;background:var(--deep);border:1px solid var(--line);border-radius:10px;color:var(--ink2);transition:border-color 180ms var(--ease),color 180ms var(--ease)}
  pre.bad{border-color:var(--bad-line);color:#fecaca}
  ul{margin:0;padding:4px 0 4px 18px;color:var(--ink2);font-size:var(--t-body)}
  li{margin-bottom:6px}
  .dead-li{color:var(--amber)}
  .meta-block{padding:14px 16px;background:var(--deep);border:1px solid var(--line);border-radius:10px;font:var(--t-sm)/1.65 ui-monospace,SFMono-Regular,Consolas,monospace;color:var(--mut);word-break:break-all}
  .meta-block code{color:var(--ink)}
  .act-bar{display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap;margin-top:22px;padding-top:18px;border-top:1px solid var(--line)}
  .btn-pri{display:inline-flex;align-items:center;padding:10px 18px;border-radius:9px;background:var(--amber);color:#161312;font:600 var(--t-sm)/1.2 inherit;border:0;cursor:pointer;transition:opacity 150ms var(--ease),transform 150ms var(--ease)}
  .btn-pri:hover{opacity:.92}
  .util-links{display:flex;align-items:center;gap:16px;flex-wrap:wrap}
  .u-link{background:none;border:0;padding:4px 0;color:var(--ink2);font:500 var(--t-sm)/1.2 inherit;cursor:pointer;border-bottom:1px solid transparent;transition:color 150ms var(--ease),border-color 150ms var(--ease)}
  .u-link:hover{color:var(--ink);border-bottom-color:var(--amber)}
  .u-link.warn{color:#fca5a5}
  .u-link.warn:hover{border-bottom-color:var(--bad)}
  .foot{margin-top:18px;padding-top:12px;border-top:1px solid var(--line);font-size:var(--t-sm);color:var(--mut);display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px}
  @media(prefers-reduced-motion:reduce){*{transition:none!important}}
</style>
</head>
<body>
<article class="sheet">
  <header class="mast">
    <div class="brand-row">
      <span class="brand-dot" id="brand-dot"></span>
      <span>nektar</span>
      <span class="status-txt" id="top-status" data-en="Verified Agent Work · Offline Proof Card" data-de="Überprüfte Agentenarbeit · Offline Proof Card">Überprüfte Agentenarbeit · Offline Proof Card</span>
    </div>
    <button class="lang-btn" id="lang-toggle" type="button">DE / EN</button>
  </header>

  <h1>%s</h1>

  <div class="flow-wrap">%s</div>
  <div class="check-bar" id="check-box" data-en="Checking embedded SHA-256 digests locally..." data-de="Prüfe eingebettete SHA-256-Hashes lokal...">Prüfe eingebettete SHA-256-Hashes lokal...</div>

  <div class="ledger">
    <div class="lrow">
      <div class="lk" data-en="1. Claimed by source" data-de="1. Angabe von Agent / Quelle">1. Angabe von Agent / Quelle</div>
      <div class="lv">%s</div>
    </div>
    <div class="lrow">
      <div class="lk" data-en="2. Traced from record" data-de="2. Aus Nachweis belegt">2. Aus Nachweis belegt</div>
      <div class="lv" data-en="%s" data-de="%s">%s</div>
    </div>
    <div class="lrow">
      <div class="lk" data-en="3. Observed &amp; checked" data-de="3. Beobachtet &amp; geprüft">3. Beobachtet &amp; geprüft</div>
      <div class="lv" data-en="%s" data-de="%s">%s</div>
    </div>
    <div class="lrow">
      <div class="lk" data-en="4. Timestamps" data-de="4. Zeitstempel">4. Zeitstempel</div>
      <div class="lv" data-en="%s" data-de="%s">%s</div>
    </div>
  </div>

  <div class="seg-bar" role="tablist" aria-label="Proof sections">
    <button class="seg-tab on" type="button" role="tab" id="tab-work" data-en="Verified record" data-de="Geprüfter Nachweis">Geprüfter Nachweis</button>
    <button class="seg-tab" type="button" role="tab" id="tab-priv" data-en="Kept private" data-de="Privat geschützt">Privat geschützt</button>
    <button class="seg-tab" type="button" role="tab" id="tab-meta" data-en="Cryptographic signature" data-de="Kryptographische Signatur">Kryptographische Signatur</button>
  </div>

  <section id="pane-work">
    <div class="ev-line">%s</div>
    <pre id="work-md">%s</pre>
  </section>

  <section id="pane-priv" hidden>
    <ul>%s</ul>
  </section>

  <section id="pane-meta" hidden>
    <div class="meta-block">
      <div data-en="%s · Signer: %s · %s" data-de="%s · Signatur: %s · %s">%s · Signatur: %s · %s</div>
      <div>CLI secp256k1 + SPV verify: <code>%s</code></div>
    </div>
  </section>

  <div class="act-bar">
    <button class="btn-pri" id="adopt-btn" type="button" data-en="+ Adopt as Memory" data-de="+ Als Erinnerung übernehmen">+ Als Erinnerung übernehmen</button>
    <div class="util-links">
      <button class="u-link" id="copy-md-btn" type="button" data-en="Copy for PR / Slack" data-de="Für PR / Slack kopieren">Für PR / Slack kopieren</button>
      <button class="u-link" id="dl-zip-btn" type="button" data-en="Download signed .zip" data-de="Signierte .zip laden">Signierte .zip laden</button>
      <button class="u-link" id="verify-btn" type="button" data-en="Re-check SHA-256" data-de="SHA-256 prüfen">SHA-256 prüfen</button>
      <button class="u-link warn" id="tamper-btn" type="button" data-en="Simulate 1-char tamper" data-de="1 Zeichen manipulieren">1 Zeichen manipulieren</button>
    </div>
  </div>
  <pre id="cmd-box" hidden style="margin-top:14px"></pre>

  <footer class="foot">
    <span data-en="Proves this record was saved and unaltered since its timestamp, never objective real-world truth." data-de="Beweist: genau so gespeichert und seit dem Zeitstempel unverändert, niemals objektive Wahrheit.">Beweist: genau so gespeichert und seit dem Zeitstempel unverändert, niemals objektive Wahrheit.</span>
    <span>nektar · offline proof card</span>
  </footer>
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
  var brandDot = document.getElementById('brand-dot');
  var tamperBtn = document.getElementById('tamper-btn');
  var cmdBox = document.getElementById('cmd-box');
  var sealRing = document.getElementById('svg-seal-ring');
  var sealDot = document.getElementById('svg-seal-dot');
  var sealRail = document.getElementById('svg-seal-rail');
  var sealLbl = document.getElementById('svg-seal-lbl');
  var origSealText = sealLbl ? sealLbl.textContent : '';

  var tabs = ['work', 'priv', 'meta'];
  function showTab(active){
    tabs.forEach(function(k){
      document.getElementById('tab-' + k).classList.toggle('on', k === active);
      document.getElementById('pane-' + k).hidden = (k !== active);
    });
  }
  tabs.forEach(function(k){
    document.getElementById('tab-' + k).addEventListener('click', function(){ showTab(k); });
  });

  function toHex(buf){
    return Array.from(new Uint8Array(buf)).map(function(b){ return b.toString(16).padStart(2,'0'); }).join('');
  }
  function b64ToBytes(b64){
    var bin = atob(b64.replace(/\s+/g,''));
    var arr = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }
  function updateSealSVG(ok){
    if (!sealRing) return;
    if (ok) {
      sealRing.setAttribute('stroke', '#f7991b');
      sealRing.setAttribute('fill', 'rgba(247,153,27,.13)');
      sealDot.setAttribute('fill', '#f7991b');
      sealRail.setAttribute('stroke', 'rgba(74,222,128,.38)');
      sealLbl.textContent = origSealText;
      sealLbl.setAttribute('fill', '#a3998d');
    } else {
      sealRing.setAttribute('stroke', '#f87171');
      sealRing.setAttribute('fill', 'rgba(248,113,113,.16)');
      sealDot.setAttribute('fill', '#f87171');
      sealRail.setAttribute('stroke', 'rgba(248,113,113,.55)');
      sealLbl.textContent = lang === 'de' ? 'gebrochen' : 'tampered';
      sealLbl.setAttribute('fill', '#f87171');
    }
  }
  async function runCheck(){
    if (!window.crypto || !crypto.subtle) {
      checkBox.className = 'check-bar';
      checkBox.textContent = lang === 'de'
        ? 'Web Crypto nicht verfügbar. Prüfe lokal per CLI: ' + meta.adoptCmd
        : 'Web Crypto unavailable. Verify locally via CLI: ' + meta.adoptCmd;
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
    var intact = mdOK && archOK;
    updateSealSVG(intact);
    if (intact) {
      checkBox.className = 'check-bar ok';
      topStatus.className = 'status-txt';
      brandDot.className = 'brand-dot';
      mdEl.className = '';
      checkBox.textContent = lang === 'de'
        ? '✓ SHA-256 intakt (Text + eingebettetes signiertes .zip · ' + ms + ' ms · 100%% offline)'
        : '✓ SHA-256 intact (text + embedded signed .zip · ' + ms + ' ms · 100%% offline)';
    } else {
      checkBox.className = 'check-bar bad';
      topStatus.className = 'status-txt bad';
      brandDot.className = 'brand-dot bad';
      mdEl.className = 'bad';
      checkBox.textContent = lang === 'de'
        ? '✗ MANIPULATION ERKANNT: SHA-256 weicht ab (' + mdDigest.slice(0,16) + '… != ' + meta.mdSha256.slice(0,16) + '… · ' + ms + ' ms)'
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
    showTab('work');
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
</html>`

// RenderProofCardDocument renders the self-contained offline HTML/CSS/JS Proof Card document.
func RenderProofCardDocument(in ProofCardTemplateInput) []byte {
	page := fmt.Sprintf(
		proofCardHTMLFmt,
		html.EscapeString(in.Title),
		html.EscapeString(in.Title),
		in.TimelineSVG,
		html.EscapeString(in.WhatDone),
		html.EscapeString(in.SourcesEN), html.EscapeString(in.SourcesDE), html.EscapeString(in.SourcesDE),
		html.EscapeString(in.ResultEN), html.EscapeString(in.ResultDE), html.EscapeString(in.ResultDE),
		html.EscapeString(in.TimestampRowEN), html.EscapeString(in.TimestampRowDE), html.EscapeString(in.TimestampRowDE),
		html.EscapeString(in.EvidenceSummary),
		html.EscapeString(in.CleanMD),
		in.PrivateListHTML,
		html.EscapeString(in.AnchorLabelEN), html.EscapeString(in.SignerShort), html.EscapeString(in.TimestampLabel),
		html.EscapeString(in.AnchorLabelDE), html.EscapeString(in.SignerShort), html.EscapeString(in.TimestampLabel),
		html.EscapeString(in.AnchorLabelDE), html.EscapeString(in.SignerShort), html.EscapeString(in.TimestampLabel),
		html.EscapeString(in.VerifyCmd),
		in.ArchiveB64,
		in.MDHashHex,
		in.ArchiveHashHex,
		escapeJSONString(in.ZipFile),
		escapeJSONString(in.AdoptCmd),
		escapeJSONString(in.PRMarkdown),
	)
	return []byte(page)
}

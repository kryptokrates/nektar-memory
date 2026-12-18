package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"html/template"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	vaultSessionCookieName = "nektar_vault_sid"
	vaultCSRFHeaderName    = "X-Nektar-Vault-CSRF"
	vaultSessionTTL        = 30 * time.Minute
	vaultMaxSessions       = 32
)

type vaultViewerSession struct {
	csrf      string
	expiresAt time.Time
}

func isStrictLoopbackHost(hostHeader string) bool {
	raw := strings.TrimSpace(hostHeader)
	if raw == "" {
		return false
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func randomHexToken(nBytes int) string {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	return hex.EncodeToString(buf)
}

func (s *Server) mintVaultSession() (sid, csrf string) {
	sid = randomHexToken(32)
	csrf = randomHexToken(32)
	if sid == "" || csrf == "" {
		return "", ""
	}
	now := time.Now()
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	if s.vaultSessions == nil {
		s.vaultSessions = make(map[string]vaultViewerSession)
	}
	for k, v := range s.vaultSessions {
		if now.After(v.expiresAt) {
			delete(s.vaultSessions, k)
		}
	}
	for len(s.vaultSessions) >= vaultMaxSessions {
		var oldestKey string
		var oldestTime time.Time
		for k, v := range s.vaultSessions {
			if oldestKey == "" || v.expiresAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.expiresAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(s.vaultSessions, oldestKey)
	}
	s.vaultSessions[sid] = vaultViewerSession{
		csrf:      csrf,
		expiresAt: now.Add(vaultSessionTTL),
	}
	return sid, csrf
}

func (s *Server) validVaultBrowserSession(r *http.Request) bool {
	if !isStrictLoopbackHost(r.Host) {
		return false
	}
	c, err := r.Cookie(vaultSessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return false
	}
	gotCSRF := strings.TrimSpace(r.Header.Get(vaultCSRFHeaderName))
	if gotCSRF == "" {
		return false
	}
	now := time.Now()
	s.vaultMu.Lock()
	sess, ok := s.vaultSessions[c.Value]
	if ok && now.After(sess.expiresAt) {
		delete(s.vaultSessions, c.Value)
		ok = false
	}
	s.vaultMu.Unlock()
	if !ok {
		return false
	}
	return len(gotCSRF) == len(sess.csrf) && subtle.ConstantTimeCompare([]byte(gotCSRF), []byte(sess.csrf)) == 1
}

func setVaultViewerSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

func (s *Server) handleVaultViewerPage(w http.ResponseWriter, r *http.Request) {
	if !isStrictLoopbackHost(r.Host) {
		http.Error(w, "forbidden: loopback host required", http.StatusForbidden)
		return
	}
	sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if sfs == "cross-site" || sfs == "same-site" {
		http.Error(w, "forbidden: open directly from Obsidian or local browser", http.StatusForbidden)
		return
	}
	sid, csrf := s.mintVaultSession()
	if sid == "" || csrf == "" {
		http.Error(w, "failed to create local viewer session", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: loopback-only local HTTP daemon; HttpOnly + SameSite=Strict + strict Host check enforced
		Name:     vaultSessionCookieName,
		Value:    sid,
		Path:     "/vault/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(vaultSessionTTL.Seconds()),
	})
	setVaultViewerSecurityHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	space := strings.TrimSpace(r.URL.Query().Get("space"))
	seq, _ := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("seq")), 10, 64)
	data := struct {
		CSRF    string
		Space   string
		Seq     int64
		Version string
	}{
		CSRF:    csrf,
		Space:   space,
		Seq:     seq,
		Version: s.Version,
	}
	_ = vaultViewerHTMLTmpl.Execute(w, data)
}

func (s *Server) handleVaultAPIList(w http.ResponseWriter, r *http.Request) {
	setVaultViewerSecurityHeaders(w)
	var body struct {
		Space string `json:"space,omitempty"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body)
	items, err := s.App.ListLockedItems(r.Context(), body.Space)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"count": len(items),
		"items": items,
	})
}

func (s *Server) handleVaultAPIRead(w http.ResponseWriter, r *http.Request) {
	setVaultViewerSecurityHeaders(w)
	var body struct {
		Space string `json:"space"`
		Seq   int64  `json:"seq"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	item, err := s.App.ReadLockedItem(r.Context(), body.Space, body.Seq)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"item": item,
	})
}

func (s *Server) handleVaultAPISave(w http.ResponseWriter, r *http.Request) {
	setVaultViewerSecurityHeaders(w)
	var body struct {
		Space string `json:"space"`
		Seq   int64  `json:"seq"`
		Text  string `json:"text"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*1024*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	item, err := s.App.UpdateLockedItem(r.Context(), body.Space, body.Seq, body.Text)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"item": item,
	})
}

func (s *Server) handleVaultAPIUnlock(w http.ResponseWriter, r *http.Request) {
	setVaultViewerSecurityHeaders(w)
	var body struct {
		Space string `json:"space"`
		Seq   int64  `json:"seq"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	res, err := s.App.UnlockItemToDisk(r.Context(), body.Space, body.Seq)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"result": res,
	})
}

var vaultViewerHTMLTmpl = template.Must(template.New("vault_viewer").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Nektar Vault — Local Encrypted Viewer</title>
<style>
  :root {
    --bg: #111317;
    --panel: #181b21;
    --panel-2: #1f232b;
    --border: #2a2f3a;
    --text: #eceff4;
    --muted: #98a2b3;
    --amber: #f59e0b;
    --amber-soft: rgba(245, 158, 11, 0.14);
    --green: #22c55e;
    --danger: #ef4444;
    --danger-soft: rgba(239, 68, 68, 0.14);
    --radius: 12px;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font: 14px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    min-height: 100vh;
    display: flex;
    flex-direction: column;
  }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 14px 22px;
    border-bottom: 1px solid var(--border);
    background: var(--panel);
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    font-weight: 650;
    font-size: 15px;
    letter-spacing: -0.01em;
  }
  .dot {
    width: 10px; height: 10px; border-radius: 50%;
    background: var(--amber);
    box-shadow: 0 0 12px rgba(245,158,11,0.65);
  }
  .pill {
    display: inline-flex; align-items: center; gap: 6px;
    font-size: 12px; padding: 4px 10px; border-radius: 999px;
    background: var(--amber-soft); color: #fcd34d; border: 1px solid rgba(245,158,11,0.3);
  }
  .pill-muted {
    background: var(--panel-2); color: var(--muted); border: 1px solid var(--border);
  }
  main {
    display: grid;
    grid-template-columns: 290px 1fr;
    flex: 1;
    min-height: 0;
  }
  @media (max-width: 820px) {
    main { grid-template-columns: 1fr; }
    aside { border-right: none; border-bottom: 1px solid var(--border); max-height: 220px; }
  }
  aside {
    border-right: 1px solid var(--border);
    background: #14171c;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }
  .aside-head {
    padding: 14px 16px 10px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    border-bottom: 1px solid var(--border);
  }
  .aside-head h2 { margin: 0; font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
  .toggle-all {
    background: transparent; color: var(--muted); border: 1px solid var(--border);
    border-radius: 6px; padding: 3px 8px; font-size: 11px; cursor: pointer;
  }
  .toggle-all:hover { color: var(--text); border-color: #464e5f; }
  .item-list { overflow-y: auto; padding: 8px; display: flex; flex-direction: column; gap: 4px; }
  .item-row {
    width: 100%; text-align: left; background: transparent; color: var(--text);
    border: 1px solid transparent; border-radius: 8px; padding: 9px 10px; cursor: pointer;
    display: flex; flex-direction: column; gap: 2px;
  }
  .item-row:hover { background: var(--panel-2); }
  .item-row.active { background: var(--amber-soft); border-color: rgba(245,158,11,0.4); }
  .item-path { font-weight: 550; font-size: 13px; word-break: break-word; }
  .item-meta { font-size: 11px; color: var(--muted); font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  section.editor-wrap {
    padding: 24px 28px;
    display: flex;
    flex-direction: column;
    gap: 16px;
    max-width: 920px;
    width: 100%;
  }
  .info-banner {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 13px 16px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }
  .title-block h1 { margin: 0 0 4px; font-size: 18px; font-weight: 650; }
  .meta-line { font-size: 12px; color: var(--muted); font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .hint {
    font-size: 13px; color: var(--muted);
    background: rgba(255,255,255,0.02);
    border-left: 3px solid var(--amber);
    padding: 9px 12px;
    border-radius: 0 8px 8px 0;
  }
  .textarea-box { position: relative; display: flex; flex-direction: column; flex: 1; }
  textarea {
    width: 100%;
    min-height: 290px;
    resize: vertical;
    background: var(--panel);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 16px;
    font: 14px/1.6 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    outline: none;
    transition: filter 0.15s ease, border-color 0.15s ease;
  }
  textarea:focus { border-color: var(--amber); }
  textarea.blurred { filter: blur(7px); user-select: none; }
  .actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
  }
  button.btn {
    border: 1px solid var(--border);
    background: var(--panel-2);
    color: var(--text);
    padding: 9px 14px;
    border-radius: 8px;
    font-size: 13px;
    font-weight: 550;
    cursor: pointer;
    transition: background 0.12s ease, border-color 0.12s ease;
  }
  button.btn:hover:not(:disabled) { border-color: #4f586b; background: #262b35; }
  button.btn:disabled { opacity: 0.45; cursor: not-allowed; }
  button.btn-primary {
    background: var(--amber); color: #111317; border-color: var(--amber); font-weight: 650;
  }
  button.btn-primary:hover:not(:disabled) { background: #fbbf24; border-color: #fbbf24; }
  button.btn-danger {
    background: var(--danger-soft); color: #fca5a5; border-color: rgba(239,68,68,0.35);
    margin-left: auto;
  }
  button.btn-danger:hover:not(:disabled) { background: rgba(239,68,68,0.24); border-color: rgba(239,68,68,0.6); }
  .confirm-bar {
    display: none;
    background: var(--danger-soft);
    border: 1px solid rgba(239,68,68,0.45);
    border-radius: var(--radius);
    padding: 12px 14px;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }
  .confirm-bar.open { display: flex; }
  .toast {
    font-size: 13px;
    padding: 10px 14px;
    border-radius: 8px;
    display: none;
  }
  .toast.ok { display: block; background: rgba(34,197,94,0.14); border: 1px solid rgba(34,197,94,0.4); color: #86efac; }
  .toast.err { display: block; background: var(--danger-soft); border: 1px solid rgba(239,68,68,0.45); color: #fca5a5; }
  .empty { color: var(--muted); padding: 24px 8px; font-size: 13px; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span class="dot"></span>
    <span>Nektar Vault</span>
    <span class="pill">Encrypted · Only Me (Level 80)</span>
  </div>
  <span class="pill pill-muted">100% Local (127.0.0.1) · v{{.Version}}</span>
</header>

<main>
  <aside>
    <div class="aside-head">
      <h2 id="list-title">Locked Secrets</h2>
      <button id="btn-scope" class="toggle-all" type="button">All Spaces</button>
    </div>
    <div id="item-list" class="item-list"><div class="empty">Loading…</div></div>
  </aside>

  <section class="editor-wrap">
    <div class="info-banner">
      <div class="title-block">
        <h1 id="item-title">Select a locked item</h1>
        <div id="item-meta" class="meta-line">Local encrypted vault — plaintext never touches cloud syncs.</div>
      </div>
      <div id="disk-badge" class="pill pill-muted" style="display:none;"></div>
    </div>

    <div class="hint">
      <strong>Why is this hidden in Obsidian?</strong> Everything inside <code>&gt; [!LOCK]</code> is encrypted locally in Nektar so passwords, IBANs, or private notes never sit as plaintext on disk or in cloud syncs. Edit safely below — or click <em>Unlock to Obsidian</em> to restore it as normal Markdown.
    </div>

    <div class="textarea-box">
      <textarea id="secret-text" placeholder="Decrypted content will appear here…" spellcheck="false" disabled></textarea>
    </div>

    <div class="actions">
      <button id="btn-save" class="btn btn-primary" type="button" disabled>Save Encrypted</button>
      <button id="btn-copy" class="btn" type="button" disabled>Copy</button>
      <button id="btn-blur" class="btn" type="button" disabled>Hide</button>
      <button id="btn-unlock" class="btn btn-danger" type="button" disabled>Unlock back to Obsidian (.md)</button>
    </div>

    <div id="confirm-bar" class="confirm-bar">
      <div id="confirm-msg" style="font-size:13px;">Write decrypted text back to disk?</div>
      <div style="display:flex;gap:8px;">
        <button id="btn-confirm-unlock" class="btn btn-primary" type="button">Yes, unlock to .md</button>
        <button id="btn-cancel-unlock" class="btn" type="button">Cancel</button>
      </div>
    </div>

    <div id="toast" class="toast"></div>
  </section>
</main>

<script>
(() => {
  const CSRF = {{.CSRF}};
  let activeSpace = {{.Space}};
  let activeSeq = {{.Seq}};
  let filterAllSpaces = !activeSpace;
  let currentItem = null;
  let blurred = false;

  const $ = (id) => document.getElementById(id);
  const elList = $("item-list");
  const elTitle = $("item-title");
  const elMeta = $("item-meta");
  const elBadge = $("disk-badge");
  const elText = $("secret-text");
  const elToast = $("toast");
  const elConfirm = $("confirm-bar");
  const elConfirmMsg = $("confirm-msg");
  const btnSave = $("btn-save");
  const btnCopy = $("btn-copy");
  const btnBlur = $("btn-blur");
  const btnUnlock = $("btn-unlock");
  const btnScope = $("btn-scope");

  function showToast(msg, isErr) {
    elToast.textContent = msg;
    elToast.className = "toast " + (isErr ? "err" : "ok");
  }
  function clearToast() {
    elToast.className = "toast";
    elToast.textContent = "";
  }

  async function apiPost(path, payload) {
    const resp = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-Nektar-Vault-CSRF": CSRF,
        "X-Nektar-CSRF": "1"
      },
      body: JSON.stringify(payload || {})
    });
    const data = await resp.json().catch(() => ({ ok: false, error: "Invalid server response" }));
    if (!resp.ok || !data.ok) {
      throw new Error(data.error || ("HTTP " + resp.status));
    }
    return data;
  }

  function updateURL(space, seq) {
    const u = new URL(window.location.href);
    u.pathname = "/vault/item";
    u.searchParams.set("space", space);
    u.searchParams.set("seq", String(seq));
    window.history.replaceState({}, "", u.toString());
  }

  async function loadList() {
    btnScope.textContent = filterAllSpaces ? "This Space" : "All Spaces";
    $("list-title").textContent = filterAllSpaces ? "All Locked Secrets" : ("Space: " + (activeSpace || "all"));
    try {
      const data = await apiPost("/vault/api/list", { space: filterAllSpaces ? "" : activeSpace });
      const items = data.items || [];
      elList.innerHTML = "";
      if (!items.length) {
        elList.innerHTML = '<div class="empty">No locked secrets found.</div>';
        return items;
      }
      for (const it of items) {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "item-row" + (it.space === activeSpace && it.seq === activeSeq ? " active" : "");
        const p = document.createElement("div");
        p.className = "item-path";
        p.textContent = it.path || (it.space + "#" + it.seq);
        const m = document.createElement("div");
        m.className = "item-meta";
        m.textContent = it.space + "#" + it.seq + (it.ehShort ? " · eh:" + it.ehShort : "");
        b.appendChild(p);
        b.appendChild(m);
        b.addEventListener("click", () => openItem(it.space, it.seq));
        elList.appendChild(b);
      }
      return items;
    } catch (err) {
      elList.innerHTML = '<div class="empty">Failed to load list: ' + err.message + '</div>';
      return [];
    }
  }

  async function openItem(space, seq) {
    clearToast();
    elConfirm.classList.remove("open");
    activeSpace = space;
    activeSeq = seq;
    updateURL(space, seq);
    try {
      const data = await apiPost("/vault/api/read", { space, seq });
      currentItem = data.item;
      elTitle.textContent = currentItem.diskRelPath || currentItem.path || (currentItem.space + "#" + currentItem.seq);
      elMeta.textContent = currentItem.space + "#" + currentItem.seq + (currentItem.ehShort ? " · eh:" + currentItem.ehShort : "");
      if (currentItem.hasDiskStub) {
        elBadge.textContent = "Linked stub: " + currentItem.diskRelPath;
        elBadge.style.display = "inline-flex";
      } else if (currentItem.attachedVault) {
        elBadge.textContent = "Vault-only (not on disk)";
        elBadge.style.display = "inline-flex";
      } else {
        elBadge.textContent = "No attached Obsidian folder";
        elBadge.style.display = "inline-flex";
      }
      elText.value = currentItem.text || "";
      elText.disabled = false;
      btnSave.disabled = false;
      btnCopy.disabled = false;
      btnBlur.disabled = false;
      btnUnlock.disabled = !currentItem.canUnlockToDisk;
      btnUnlock.title = currentItem.canUnlockToDisk
        ? ("Restore plaintext into " + currentItem.diskRelPath)
        : "Connect an Obsidian vault for this Space with /nektar connect to unlock back to disk";
      await loadList();
    } catch (err) {
      currentItem = null;
      elTitle.textContent = "Could not open item";
      elText.value = "";
      elText.disabled = true;
      btnSave.disabled = true;
      btnCopy.disabled = true;
      btnBlur.disabled = true;
      btnUnlock.disabled = true;
      showToast(err.message, true);
    }
  }

  btnScope.addEventListener("click", () => {
    filterAllSpaces = !filterAllSpaces;
    loadList();
  });

  btnBlur.addEventListener("click", () => {
    blurred = !blurred;
    elText.classList.toggle("blurred", blurred);
    btnBlur.textContent = blurred ? "Reveal" : "Hide";
  });

  btnCopy.addEventListener("click", async () => {
    if (!currentItem) return;
    try {
      await navigator.clipboard.writeText(elText.value);
      showToast("Copied decrypted text to clipboard.", false);
    } catch {
      elText.select();
      document.execCommand("copy");
      showToast("Copied decrypted text.", false);
    }
  });

  btnSave.addEventListener("click", async () => {
    if (!currentItem) return;
    clearToast();
    btnSave.disabled = true;
    try {
      const data = await apiPost("/vault/api/save", {
        space: currentItem.space,
        seq: currentItem.seq,
        text: elText.value
      });
      const updated = data.item;
      currentItem = updated;
      activeSpace = updated.space;
      activeSeq = updated.seq;
      updateURL(updated.space, updated.seq);
      elMeta.textContent = updated.space + "#" + updated.seq + (updated.ehShort ? " · eh:" + updated.ehShort : "");
      const stubNote = updated.hasDiskStub ? (" and updated stub in " + updated.diskRelPath) : " (stays off disk)";
      showToast("Saved encrypted revision #" + updated.seq + stubNote + ".", false);
      await loadList();
    } catch (err) {
      showToast("Save failed: " + err.message, true);
    } finally {
      btnSave.disabled = false;
    }
  });

  btnUnlock.addEventListener("click", () => {
    if (!currentItem || !currentItem.canUnlockToDisk) return;
    elConfirmMsg.textContent = currentItem.hasDiskStub
      ? ("Replace the [!LOCKED] block in \"" + currentItem.diskRelPath + "\" with plain readable Markdown on disk?")
      : ("Write this secret as plain readable Markdown to \"" + currentItem.diskRelPath + "\" inside your Obsidian vault?");
    elConfirm.classList.add("open");
  });

  $("btn-cancel-unlock").addEventListener("click", () => elConfirm.classList.remove("open"));

  $("btn-confirm-unlock").addEventListener("click", async () => {
    if (!currentItem) return;
    clearToast();
    elConfirm.classList.remove("open");
    btnUnlock.disabled = true;
    try {
      const data = await apiPost("/vault/api/unlock", {
        space: currentItem.space,
        seq: currentItem.seq
      });
      const r = data.result || {};
      showToast("Unlocked! Plain Markdown restored to " + (r.diskRelPath || r.diskPath) + " — visible in Obsidian now.", false);
      elBadge.textContent = "Unlocked on disk: " + (r.diskRelPath || "");
    } catch (err) {
      showToast("Unlock failed: " + err.message, true);
      btnUnlock.disabled = false;
    }
  });

  (async () => {
    const items = await loadList();
    if (activeSpace && activeSeq > 0) {
      await openItem(activeSpace, activeSeq);
    } else if (items.length > 0) {
      await openItem(items[0].space, items[0].seq);
    }
  })();
})();
</script>
</body>
</html>
`))

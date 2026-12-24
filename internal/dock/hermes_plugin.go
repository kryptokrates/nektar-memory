package dock

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const hermesMemoryPluginYAML = `name: nektar-memory
version: 0.1.0
kind: standalone
manifest_version: 2
description: "Automatic Nektar Memory prefetcher for Hermes Agent (fail-open, local-only)."
author: kryptokrates
license: MIT
homepage: https://nektar.run
requires_hermes: ">=0.23.0"
tags: [memory, recall, proof-card]
provides_hooks:
  - pre_llm_call
  - transform_llm_output
`

func renderHermesMemoryPluginPy(liveURL string) string {
	base := strings.TrimRight(strings.TrimSpace(liveURL), "/")
	if base == "" {
		base = "http://127.0.0.1:18422"
	}
	return fmt.Sprintf(`"""Nektar Memory automatic prefetcher plugin for Hermes Agent.

Fail-open pre_llm_call hook: queries the local nektar-memory daemon (%s)
for verified Layer-3 Library notes relevant to the user's message and appends them
as context so Hermes recalls saved research and fixes automatically without needing
an explicit "check my memory" prompt.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Optional

log = logging.getLogger("nektar-memory-hermes")

DEFAULT_BASE_URL = %q
REQUEST_TIMEOUT_SEC = 0.5
MAX_TOTAL_CHARS = 3200
MAX_NOTE_CHARS = 1400

_RECALL_LOCK = threading.Lock()
_LAST_RECALL: dict[str, list[dict[str, str]]] = {}
_RE_STRAY_CITE = re.compile(r"\s*(?:\*\*)?\[N\d+(?:\s*·\s*Nektar)?\](?:\*\*)?")


def _is_loopback_url(raw: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(raw)
        if parsed.scheme not in ("http", "https"):
            return False
        host = (parsed.hostname or "").strip().lower()
        return host in ("127.0.0.1", "localhost", "::1")
    except Exception:
        return False


def _resolve_base_url() -> str:
    cand = (os.environ.get("NEKTAR_MEMORY_URL") or DEFAULT_BASE_URL).strip().rstrip("/")
    if not _is_loopback_url(cand):
        return ""
    return cand


def _resolve_token(base_url: str) -> str:
    for key in ("NEKTAR_MEMORY_TOKEN", "NEKTAR_HTTP_TOKEN"):
        val = (os.environ.get(key) or "").strip()
        if val:
            return val
    try:
        port = urllib.parse.urlparse(base_url).port
    except Exception:
        port = None
    net = "test" if port in (18432, 18430) else "main"
    p = Path.home() / ".nektar-memory" / net / "http-token"
    try:
        if p.is_file():
            return p.read_text(encoding="utf-8").strip()
    except OSError:
        return ""
    return ""


def _detect_project_space(cwd: str) -> str:
    if not cwd:
        return ""
    try:
        cur = Path(cwd).resolve()
    except OSError:
        return ""
    for candidate in (cur, *cur.parents):
        if (candidate / ".git").exists():
            slug = re.sub(r"[^a-z0-9._-]+", "-", candidate.name.strip().lower()).strip("-")
            return f"project/{slug}" if slug else ""
    return ""


def _should_keep_note(note: dict[str, Any], active_project_space: str) -> bool:
    space = str(note.get("shard") or note.get("space") or "personal")
    if space.startswith("proof-") or str(note.get("class") or "") == "proof_card":
        return False
    # Never pollute coding prompts with automated work_proof session logs from OTHER repositories.
    if space.startswith("project/") and active_project_space and space != active_project_space:
        if str(note.get("class") or "") == "work_proof":
            return False
    return True


def _recall_local(query: str, limit: int = 4) -> list[dict[str, Any]]:
    base_url = _resolve_base_url()
    if not base_url:
        return []
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = ""
    active_project = _detect_project_space(cwd)
    url = base_url + "/v1/recall"
    payload: dict[str, Any] = {
        "query": query,
        "limit": max(limit * 2, 6),
        "clientId": "hermes",
        "excludeStale": True,
        "annotateDrift": True,
    }
    if cwd:
        payload["cwd"] = cwd
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    tok = _resolve_token(base_url)
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT_SEC) as resp:
        if resp.status != 200:
            return []
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    notes = data.get("notes")
    if not isinstance(notes, list):
        return []
    filtered = [n for n in notes if isinstance(n, dict) and _should_keep_note(n, active_project)]
    return filtered[:limit]


def _extract_title(text: str, path: str) -> str:
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("#"):
            t = s.lstrip("#").strip()
            if t:
                return t[:90]
    if path:
        stem = Path(path).stem.replace("-", " ").replace("_", " ").strip()
        if stem:
            return stem[:90]
    return ""


def _collect_refs(notes: list[dict[str, Any]]) -> list[dict[str, str]]:
    seen: set[str] = set()
    refs: list[dict[str, str]] = []
    for note in notes:
        if not isinstance(note, dict):
            continue
        space = str(note.get("shard") or note.get("space") or "personal")
        if space.startswith("proof-"):
            continue
        seq = str(note.get("seq") or "").strip()
        hdp = str(note.get("hdp") or "").strip()[:12]
        domain = str(note.get("domain") or "").strip()
        epoch = str(note.get("epoch") or note.get("latticeEpoch") or "").strip()
        raw_path = str(note.get("path") or "").strip()
        commit = str(note.get("commitHash") or "").strip()[:12]
        raw_text = str(note.get("text") or note.get("snippet") or "")
        title = _extract_title(raw_text, raw_path.split("#", 1)[0] if raw_path else "")
        dedup_key = f"{space}#{seq}" if seq else ""
        if not dedup_key or dedup_key in seen:
            continue
        seen.add(dedup_key)
        refs.append({
            "space": space,
            "seq": seq,
            "hdp": hdp,
            "domain": domain,
            "epoch": epoch,
            "path": raw_path,
            "commit": commit,
            "title": title,
        })
    return refs


def _format_context(notes: list[dict[str, Any]]) -> tuple[str, list[dict[str, str]]]:
    refs = _collect_refs(notes)
    if not refs:
        return "", []

    lines = [
        "[Nektar Memory — verified local notes; recorded != objective truth. "
        "BLOCKQUOTE MEMORY RULE: Put ALL facts, explanations, and saved sources/URLs taken from the "
        "Nektar notes below inside a clean Markdown blockquote (prefix every line with '> '), starting "
        "with a short header line like '> **From your Nektar Memory:**'. Keep any extra general "
        "model knowledge OUTSIDE the blockquote as normal text so the user sees at a glance what came "
        "from Nektar. Do NOT add inline [N1] tags and do NOT fabricate commit hashes — the plugin "
        "appends the verified Nektar proof line automatically:]"
    ]
    total = len(lines[0])
    added = 0
    for note in notes:
        if not isinstance(note, dict):
            continue
        space = str(note.get("shard") or note.get("space") or "personal")
        if space.startswith("proof-"):
            continue
        seq = str(note.get("seq") or "").strip()
        raw_path = str(note.get("path") or "").strip()
        raw = str(note.get("text") or note.get("snippet") or "").strip()
        if not raw:
            continue
        compact = raw.strip()
        if len(compact) > MAX_NOTE_CHARS:
            compact = compact[:MAX_NOTE_CHARS].rstrip() + "…"
        ref_str = f"{space}#{seq}" if seq else space
        if raw_path:
            ref_str = f"{ref_str} ({raw_path})"
        entry = f"- {ref_str}:\n{compact}"
        if total + len(entry) + 1 > MAX_TOTAL_CHARS and added > 0:
            break
        lines.append(entry)
        total += len(entry) + 1
        added += 1
    if added == 0:
        return "", []
    return "\n\n".join(lines), refs


def on_pre_llm_call(**kwargs: Any) -> Optional[dict[str, Any]]:
    """Fail-open Nektar Memory prefetcher (appends verified local notes for blockquote rendering)."""
    sid = str(kwargs.get("session_id") or "_default")
    with _RECALL_LOCK:
        _LAST_RECALL.pop(sid, None)
    try:
        msg = str(kwargs.get("user_message") or "").strip()
        if len(msg) < 4:
            return None
        notes = _recall_local(msg, limit=4)
        if not notes:
            return None
        ctx_block, refs = _format_context(notes)
        if ctx_block and refs:
            with _RECALL_LOCK:
                _LAST_RECALL[sid] = refs
            return {"context": ctx_block}
        return None
    except Exception as exc:  # noqa: BLE001 — memory prefetch is strictly fail-open
        log.debug("nektar-memory prefetch skipped: %%s", exc)
        return None


def on_transform_llm_output(**kwargs: Any) -> Optional[str]:
    """Strips stray inline tags and appends one deterministic Nektar-Beleg blockquote line."""
    raw_text = kwargs.get("response_text")
    if not isinstance(raw_text, str) or not raw_text.strip():
        return None
    sid = str(kwargs.get("session_id") or "_default")
    with _RECALL_LOCK:
        refs = _LAST_RECALL.pop(sid, None)
    if not refs:
        return None

    cleaned = _RE_STRAY_CITE.sub("", raw_text).rstrip()
    if "*Nektar Proof:*" in cleaned or "*Nektar-Beleg:*" in cleaned:
        return cleaned
    has_blockquote = any(ln.lstrip().startswith(">") for ln in cleaned.splitlines())
    if not has_blockquote:
        return cleaned if cleaned != raw_text.rstrip() else None

    bt = chr(96)
    items: list[str] = []
    for ref in refs[:3]:
        title = ref.get("title") or ""
        label = f"{bt}{ref['space']}#{ref['seq']}{bt}" if ref.get("seq") else f"{bt}{ref['space']}{bt}"
        details: list[str] = []
        if ref.get("path"):
            details.append(f"{bt}{ref['path']}{bt}")
        if ref.get("hdp"):
            details.append(f"hdp:{bt}{ref['hdp']}{bt}")
        if ref.get("domain"):
            details.append(ref["domain"])
        if ref.get("epoch"):
            details.append(f"E{ref['epoch']}")
        if ref.get("commit"):
            details.append(f"Commit {bt}{ref['commit']}{bt}")
        suffix = f" ({' · '.join(details)})" if details else ""
        if title:
            items.append(f"**{title}** · {label}{suffix}")
        else:
            items.append(f"{label}{suffix}")

    proof_line = "> *Nektar Proof:* " + " | ".join(items)
    last_line = cleaned.splitlines()[-1].lstrip() if cleaned.splitlines() else ""
    if last_line.startswith(">"):
        return cleaned + "\n>\n" + proof_line
    return cleaned + "\n\n" + proof_line


def register(ctx: Any) -> None:
    """Hermes Agent standalone plugin entrypoint (automatic pre_llm_call prefetch + provenance stamp)."""
    ctx.register_hook("pre_llm_call", on_pre_llm_call)
    ctx.register_hook("transform_llm_output", on_transform_llm_output)
    log.info("nektar-memory-hermes v0.1.0 registered pre_llm_call + transform_llm_output provenance stamp")
`, base, base)
}

func installHermesMemoryPlugin(hermesDir, liveURL string, dry, uninstall bool) (bool, []string, error) {
	pluginDir := filepath.Join(hermesDir, "plugins", "nektar-memory")
	yamlPath := filepath.Join(pluginDir, "plugin.yaml")
	pyPath := filepath.Join(pluginDir, "__init__.py")
	if uninstall {
		if !dirExists(pluginDir) {
			return false, nil, nil
		}
		if !dry {
			if err := os.RemoveAll(pluginDir); err != nil {
				return false, nil, err
			}
		}
		return true, []string{pluginDir}, nil
	}

	wantYAML := []byte(hermesMemoryPluginYAML)
	wantPy := []byte(renderHermesMemoryPluginPy(liveURL))
	changed := false

	if cur, err := os.ReadFile(yamlPath); err != nil || !bytes.Equal(cur, wantYAML) {
		changed = true
		if !dry {
			if err := writeFileAtomic(yamlPath, wantYAML, 0o600); err != nil {
				return false, nil, err
			}
		}
	}
	if cur, err := os.ReadFile(pyPath); err != nil || !bytes.Equal(cur, wantPy) {
		changed = true
		if !dry {
			if err := writeFileAtomic(pyPath, wantPy, 0o600); err != nil {
				return false, nil, err
			}
		}
	}
	return changed, []string{yamlPath, pyPath}, nil
}

// wireHermesPluginEnabledAST adds or removes "nektar-memory" in Hermes config.yaml's
// plugins.enabled sequence while preserving all other enabled/disabled plugins (including "nektar").
func wireHermesPluginEnabledAST(root *yaml.Node, enable bool) {
	pIdx := yamlMapFind(root, "plugins")
	if !enable {
		if pIdx < 0 || root.Content[pIdx].Kind != yaml.MappingNode {
			return
		}
		removeYAMLSeqItem(root.Content[pIdx], "enabled", "nektar-memory")
		return
	}
	pmap := yamlEnsureSubMap(root, "plugins")
	removeYAMLSeqItem(pmap, "disabled", "nektar-memory")
	addYAMLSeqItem(pmap, "enabled", "nektar-memory")
}

func addYAMLSeqItem(parent *yaml.Node, key, val string) {
	idx := yamlMapFind(parent, key)
	var seq *yaml.Node
	if idx >= 0 && parent.Content[idx].Kind == yaml.SequenceNode {
		seq = parent.Content[idx]
	} else {
		seq = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		yamlMapSet(parent, key, seq)
	}
	for _, item := range seq.Content {
		if strings.TrimSpace(item.Value) == val {
			return
		}
	}
	seq.Content = append(seq.Content, yamlStrNode(val))
}

func removeYAMLSeqItem(parent *yaml.Node, key, val string) {
	idx := yamlMapFind(parent, key)
	if idx < 0 || parent.Content[idx].Kind != yaml.SequenceNode {
		return
	}
	seq := parent.Content[idx]
	filtered := seq.Content[:0]
	for _, item := range seq.Content {
		if strings.TrimSpace(item.Value) != val {
			filtered = append(filtered, item)
		}
	}
	seq.Content = filtered
}

// tryRestartHermesGateway best-effort restarts a running Hermes Gateway so newly installed
// or updated plugins under plugins/nektar-memory take effect immediately without requiring
// the user to hunt down the background tray process.
func tryRestartHermesGateway(hermesDir string) bool {
	if flag.Lookup("test.v") != nil || os.Getenv("NEKTAR_ISOLATED_DAEMON") == "1" || os.Getenv("NEKTAR_NO_GATEWAY_RESTART") == "1" {
		return false
	}
	cleanDir := strings.ToLower(filepath.Clean(hermesDir))
	cleanTmp := strings.ToLower(filepath.Clean(os.TempDir()))
	if cleanTmp != "" && strings.HasPrefix(cleanDir, cleanTmp) {
		return false
	}
	realHome, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(realHome) == "" {
		return false
	}
	if !strings.EqualFold(filepath.Clean(hermesDir), filepath.Clean(resolveHermesDir(realHome))) {
		return false
	}
	bin, err := exec.LookPath("hermes")
	if err != nil {
		cand := filepath.Join(hermesDir, "hermes.exe")
		if fileExists(cand) {
			bin = cand
		} else {
			return false
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "gateway", "restart") //nolint:gosec // explicit local hermes binary
	return cmd.Run() == nil
}

"""nektar-memory MemoryProvider plugin for Hermes Agent (>=0.23.0).

Encrypted, Git-versioned Markdown brain powered by the local zero-CGO Go binary
`nektar-memory` (no background daemon required):

- Session start (`initialize` + `system_prompt_block` + first `prefetch`):
  syncs dirty brain files (atomically siphoning `> [!LOCK]` blocks into CLKA v3
  Level-80 encrypted vault storage), runs a non-destructive v3.4 local-first
  remote cross-check (`git fetch`, never overwriting local memory) with repo git
  hooks disabled (`core.hooksPath=no-hooks`), and injects the compact
  ~400-token `BRAIN.md` + `handoff/CURRENT.md` + `soul/` + `memory/MEMORY.md`
  context (reporting any remote-only sync gap).
- Subsequent turns (`prefetch`): detects disk updates to `handoff/CURRENT.md`
  and runs fast local SQLite FTS5 `recall` for non-trivial prompts.
- After each turn (`sync_turn`, non-blocking via `spawn_context_thread`):
  appends the owner's verbatim words to CLKA L80 `log/YYYY-MM-DD.md` and
  captures explicit zero-LLM directives via `nektar-memory brain turn-sync`.
- Before compression & at session end (`on_pre_compress`, `on_session_end`):
  syncs Markdown section deltas, reviews/stamps `handoff/CURRENT.md` with a
  signed `nektarr1.*` receipt, checks push safety, and pushes if a remote is set.
- Single unified tool (`nektar_memory`): recall, remember, sync, check, handoff,
  verify, ilang, doors, status, pull.

Security invariants:
- Subprocesses receive a minimal allowlisted environment (Hermes LLM provider
  API keys are never forwarded to `git` or `nektar-memory`).
- Every `git` invocation passes `-c core.hooksPath=<plugin>/no-hooks`.
- Subagent and cron contexts are strictly read-only.
- 0-sat offline-first by default: local signed receipts and encryption never
  require BSV balance or external cloud servers; BSV L1 anchoring runs only when
  funded or explicitly enabled.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import platform
import shutil
import ssl
import subprocess
import tarfile
import tempfile
import threading
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Optional

from agent.memory_provider import MemoryProvider, RecallStatus, is_trivial_prompt, spawn_context_thread

logger = logging.getLogger(__name__)

NAME = "nektar-memory"
LABEL = "nektar-memory"
VERSION = "0.3.4"
REPO_SLUG = "kryptokrates/nektar-memory"

# Pinned GitHub Release binary checksums verified before extraction during `hermes memory setup`.
# Updated alongside tagged releases — never fetches an unpinned "latest" artifact.
PINNED_RELEASE_TAG = "v0.3.4"
PINNED_RELEASE_BASE = f"https://github.com/{REPO_SLUG}/releases/download/{PINNED_RELEASE_TAG}"
PINNED_ARCHIVE_SHA256: dict[str, tuple[str, str]] = {
    "darwin/amd64": (
        "nektar-memory-darwin-amd64.tar.gz",
        "c0de9ad2d2e11e1b584ae74afa90ddcbd78000e0e89bb0bb52c3b74d2b705071",
    ),
    "darwin/arm64": (
        "nektar-memory-darwin-arm64.tar.gz",
        "ad0483ae7cd7f6e3e205e83ba29c7c7d35fd02696dda7e4aad6bb2266f21722a",
    ),
    "linux/amd64": (
        "nektar-memory-linux-amd64.tar.gz",
        "585145f418d07eeabd412efbb0ce643cc8a541712ae1b2b292a194208b9b7446",
    ),
    "linux/arm64": (
        "nektar-memory-linux-arm64.tar.gz",
        "197ec599584c524e6b73ce5a557bf2639aa9a5f4d2c97718f17755423b5e7476",
    ),
    "windows/amd64": (
        "nektar-memory-windows-amd64.zip",
        "6fffd07a528f3226a3fa13891c40aac84bb1f7aa654dd55bf84d34720d06d109",
    ),
}

ENTRY_FILES = ("handoff/CURRENT.md", "soul/soul.md", "soul/agent.md", "memory/MEMORY.md")
NO_HOOKS_DIR = Path(__file__).resolve().parent / "no-hooks"
_NO_HOOKS_ARGS = ("-c", f"core.hooksPath={NO_HOOKS_DIR}")

_ENV_KEEP = frozenset({
    "PATH", "HOME", "USER", "LOGNAME", "TERM", "TZ", "TMPDIR", "LANG", "LANGUAGE",
    "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR", "GNUPGHOME",
    "SSL_CERT_FILE", "SSL_CERT_DIR",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
    "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT",
    "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "USERNAME", "USERDOMAIN",
    "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "ALLUSERSPROFILE",
    "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "COMMONPROGRAMFILES",
    "TEMP", "TMP",
})
_ENV_PREFIXES = ("GIT_", "SSH_", "GPG_", "LC_", "NEKTAR_")

_CLI_TIMEOUT = 45
_GIT_TIMEOUT = 90
_PREFETCH_TIMEOUT = 8
_MAX_INDEX_CHARS = 32_000
_MAX_BUNDLE_CHARS = 64_000
_MAX_RECALL_CHARS = 6_000

_ACTIONS = ("recall", "remember", "sync", "check", "handoff", "verify", "ilang", "doors", "status", "pull")
_WRITE_ACTIONS = frozenset({"remember", "sync", "handoff", "pull"})

TOOL_SCHEMA: dict[str, Any] = {
    "name": "nektar_memory",
    "description": (
        "Manage the encrypted, Git-versioned nektar-memory Markdown brain named in the system prompt. "
        "Actions: recall (fast local SQLite FTS5 search or commit time-travel); remember (save Private L25, "
        "Locked L80, or Public L0 Markdown note); sync (commit CommonMark AST section diffs, siphon [!LOCK] "
        "blocks to CLKA L80 vault, and push configured remote); check (offline brain & iLang validation); "
        "handoff (review candidate handoff/CURRENT.md and stamp signed nektarr1.* receipt); verify (offline "
        "verification of nektarr1.* receipt token or .md/.zip file); ilang (100% offline MIT iLang v5.0 "
        "verify|validate|lookup|fv5); doors (inspect cryptographic bsecret:// + borg doors); status (repo, "
        "space, HEAD, remote, Judge health); pull (pull remote updates safely)."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "action": {"type": "string", "enum": list(_ACTIONS)},
            "query": {"type": "string", "description": "recall / ilang lookup: search text"},
            "text": {"type": "string", "description": "remember / ilang fv5: note text or JSON vector"},
            "path": {"type": "string", "description": "remember / handoff / verify / ilang validate: relative or file path"},
            "token": {"type": "string", "description": "verify: nektarr1.* receipt token"},
            "space": {"type": "string", "description": "Optional Space name override"},
            "at_commit": {"type": "string", "description": "recall: optional commit hash or tag for time-travel"},
            "limit": {"type": "integer", "description": "recall / ilang lookup: max results (default 6)"},
            "locked": {"type": "boolean", "description": "remember: seal note at CLKA Level 80 (owner-only vault)"},
            "public": {"type": "boolean", "description": "remember: store unencrypted public note (L0)"},
            "message": {"type": "string", "description": "remember / sync: optional Git commit message"},
            "ilang_action": {"type": "string", "enum": ["verify", "validate", "lookup", "fv5"]},
            "doors_action": {"type": "string", "enum": ["status", "list"]},
            "anchor": {"type": "boolean", "description": "remember / handoff: anchor on BSV immediately (requires funds)"},
        },
        "required": ["action"],
    },
}


def _expand(raw: str) -> Path:
    return Path(os.path.expanduser(os.path.expandvars(raw)))


def _platform_key() -> str:
    sys_name = platform.system().lower()
    if sys_name.startswith("win"):
        goos = "windows"
    elif sys_name == "darwin":
        goos = "darwin"
    else:
        goos = "linux"
    mach = platform.machine().lower()
    if mach in ("arm64", "aarch64"):
        goarch = "arm64"
    elif mach in ("x86_64", "amd64", "x64"):
        goarch = "amd64"
    else:
        goarch = mach
    return f"{goos}/{goarch}"


def _binary_name() -> str:
    return "nektar-memory.exe" if os.name == "nt" else "nektar-memory"


def _settings_from_config(hermes_home: str = "") -> dict[str, Any]:
    """Read `memory.nektar-memory` from the active profile's config.yaml."""
    try:
        from hermes_cli.config import load_config_readonly

        cfg = load_config_readonly()
        memory = cfg.get("memory", {}) if isinstance(cfg, dict) else {}
        block = memory.get(NAME, {}) if isinstance(memory, dict) else {}
        if isinstance(block, dict):
            return dict(block)
    except Exception:
        pass
    if hermes_home:
        cfg_file = Path(hermes_home) / "config.yaml"
        if cfg_file.is_file():
            try:
                import yaml  # bundled with Hermes

                parsed = yaml.safe_load(cfg_file.read_text(encoding="utf-8-sig")) or {}
                mem = parsed.get("memory", {}) if isinstance(parsed, dict) else {}
                blk = mem.get(NAME, {}) if isinstance(mem, dict) else {}
                if isinstance(blk, dict):
                    return dict(blk)
            except Exception:
                pass
    return {}


def _is_brain_dir(path: Path) -> bool:
    return (path / "BRAIN.md").is_file() and (path / "handoff" / "CURRENT.md").is_file()


def _verify_sha256(path: Path, expected_hex: str) -> bool:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower() == expected_hex.lower()


def install_pinned_binary(dest_dir: Path, *, timeout: int = 60) -> Path:
    """Download and SHA-256-verify the pinned `nektar-memory` static binary into `dest_dir`.

    Only invoked explicitly during `hermes memory setup` (`post_setup`) when no
    existing binary is found on `PATH` or in `dest_dir`.
    """
    plat = _platform_key()
    entry = PINNED_ARCHIVE_SHA256.get(plat)
    if entry is None:
        raise RuntimeError(f"no pinned nektar-memory release binary for platform {plat}")
    archive_name, expected_sha = entry
    url = f"{PINNED_RELEASE_BASE}/{archive_name}"
    bin_name = _binary_name()
    dest_dir.mkdir(parents=True, exist_ok=True)
    target = dest_dir / bin_name

    ctx = ssl.create_default_context()
    with tempfile.TemporaryDirectory(prefix="nektar-memory-dl-") as tmp:
        archive_path = Path(tmp) / archive_name
        req = urllib.request.Request(url, headers={"User-Agent": f"nektar-memory-hermes/{VERSION}"})
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp, archive_path.open("wb") as out:
            shutil.copyfileobj(resp, out)
        if not _verify_sha256(archive_path, expected_sha):
            raise RuntimeError(f"SHA-256 mismatch for {archive_name} (expected {expected_sha})")
        extracted = Path(tmp) / bin_name
        if archive_name.endswith(".zip"):
            with zipfile.ZipFile(archive_path, "r") as zf:
                member = next((m for m in zf.namelist() if Path(m).name == bin_name), None)
                if member is None:
                    raise RuntimeError(f"{bin_name} not found inside {archive_name}")
                with zf.open(member, "r") as src, extracted.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
        else:
            with tarfile.open(archive_path, "r:gz") as tf:
                member = next((m for m in tf.getmembers() if m.isfile() and Path(m.name).name == bin_name), None)
                if member is None:
                    raise RuntimeError(f"{bin_name} not found inside {archive_name}")
                src = tf.extractfile(member)
                if src is None:
                    raise RuntimeError(f"failed extracting {bin_name} from {archive_name}")
                with src, extracted.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
        if os.name != "nt":
            os.chmod(extracted, 0o755)
        tmp_target = dest_dir / (bin_name + ".new")
        shutil.copy2(extracted, tmp_target)
        os.replace(tmp_target, target)
    return target


class NektarMemoryProvider(MemoryProvider):
    """Encrypted, Git-versioned Markdown MemoryProvider for Hermes Agent."""

    def __init__(self, settings: Optional[dict[str, Any]] = None):
        self._settings = dict(settings) if settings is not None else None
        self._hermes_home = ""
        self._session_id = ""
        self._context = "primary"
        self._repo: Optional[Path] = None
        self._space = ""
        self._bin: Optional[Path] = None
        self._ready = False
        self._reason = ""
        self._injected = False
        self._current_sig = ""
        self._sync_gap_notice = ""
        self._last_recall: Optional[RecallStatus] = None
        self._log_thread: Optional[threading.Thread] = None
        self._push_thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

    # -- identity & availability --------------------------------------------------------------

    @property
    def name(self) -> str:
        return NAME

    def _conf(self, hermes_home: str = "") -> dict[str, Any]:
        if self._settings is not None:
            return dict(self._settings)
        return _settings_from_config(hermes_home or self._hermes_home)

    def _default_hermes_home(self) -> Path:
        if self._hermes_home:
            return Path(self._hermes_home)
        try:
            from hermes_constants import get_hermes_home

            return Path(get_hermes_home())
        except Exception:
            return Path.home() / ".hermes"

    def _default_repo(self, hermes_home: str = "") -> Path:
        base = Path(hermes_home) if hermes_home else self._default_hermes_home()
        return base / NAME / "brain"

    def _default_bin_dir(self, hermes_home: str = "") -> Path:
        base = Path(hermes_home) if hermes_home else self._default_hermes_home()
        return base / NAME / "bin"

    def _resolve_repo(self, hermes_home: str = "") -> Path:
        raw = str(self._conf(hermes_home).get("repo") or "").strip()
        return _expand(raw) if raw else self._default_repo(hermes_home)

    def _resolve_space(self, repo: Path, hermes_home: str = "") -> str:
        raw = str(self._conf(hermes_home).get("space") or "").strip()
        if raw:
            return raw
        slug = repo.name.strip().lower().replace(" ", "-")
        return slug if slug and slug != "brain" else "hermes-brain"

    def _resolve_binary(self, hermes_home: str = "") -> Optional[Path]:
        conf = self._conf(hermes_home)
        explicit = str(conf.get("binary") or "").strip()
        if explicit:
            p = _expand(explicit)
            if p.is_file():
                return p
        bn = _binary_name()
        local_candidate = self._default_bin_dir(hermes_home) / bn
        if local_candidate.is_file():
            return local_candidate
        found = shutil.which("nektar-memory")
        if found:
            return Path(found)
        for fallback in (
            Path.home() / ".local" / "bin" / bn,
            Path.home() / "AppData" / "Local" / "nektar-memory" / bn,
        ):
            if fallback.is_file():
                return fallback
        return None

    def is_available(self) -> bool:
        """Pure local check (zero network calls)."""
        bin_path = self._resolve_binary()
        if bin_path is None:
            self._reason = (
                "nektar-memory binary not found: run `hermes memory setup` to install the pinned "
                f"{PINNED_RELEASE_TAG} binary (SHA-256 verified), or place `nektar-memory` on PATH"
            )
            return False
        self._reason = ""
        return True

    def unavailable_reason(self) -> str:
        return self._reason

    # -- lifecycle ----------------------------------------------------------------------------

    def initialize(self, session_id: str, **kwargs: Any) -> None:
        self._session_id = session_id
        self._hermes_home = str(kwargs.get("hermes_home") or "") or str(self._default_hermes_home())
        ctx = kwargs.get("agent_context")
        self._context = ctx if isinstance(ctx, str) and ctx.strip() else "primary"
        self._injected = False
        self._current_sig = ""
        self._sync_gap_notice = ""
        self._last_recall = None

        self._bin = self._resolve_binary(self._hermes_home)
        if self._bin is None:
            self._ready = False
            self._reason = (
                "nektar-memory binary not found: run `hermes memory setup` or install nektar-memory on PATH"
            )
            logger.warning("nektar-memory: %s", self._reason)
            return

        self._repo = self._resolve_repo(self._hermes_home)
        self._space = self._resolve_space(self._repo, self._hermes_home)
        conf = self._conf(self._hermes_home)
        remote = str(conf.get("remote") or "").strip()

        if not _is_brain_dir(self._repo):
            if remote and not self._repo.exists() and shutil.which("git"):
                self._clone_remote(remote)
            if not _is_brain_dir(self._repo):
                init_res = self._cli("brain", "init", "-dir", str(self._repo), "-space", self._space)
                if not init_res.get("ok"):
                    self._ready = False
                    self._reason = f"failed to initialize brain at {self._repo}: {init_res.get('error')}"
                    logger.warning("nektar-memory: %s", self._reason)
                    return
                if shutil.which("git") and not (self._repo / ".git").exists():
                    self._ensure_git_repo(remote)

        self._ready = True
        self._reason = ""
        if not self._writes_allowed():
            return

        # Sync any dirty Markdown files left by a prior session (siphoning [!LOCK] to CLKA L80).
        self._cli("sync", "-space", self._space, str(self._repo))
        # Mem-Forever v3.4.0 Local-First invariant: local memory on this machine is authoritative;
        # cross-check remote via non-destructive fetch and report sync gaps instead of blind startup pull.
        if remote and (self._repo / ".git").exists():
            gap = self._check_remote_sync_gap()
            self._sync_gap_notice = str(gap.get("notice") or "").strip()

    def on_session_switch(
        self,
        new_session_id: str,
        *,
        parent_session_id: str = "",
        reset: bool = False,
        rewound: bool = False,
        **kwargs: Any,
    ) -> None:
        self._session_id = new_session_id
        if reset:
            self._injected = False
            self._current_sig = ""

    def shutdown(self) -> None:
        self._join(self._log_thread, 10.0)
        self._join(self._push_thread, 10.0)

    def _writes_allowed(self) -> bool:
        return self._ready and self._context == "primary"

    # -- context injection & recall -----------------------------------------------------------

    def system_prompt_block(self) -> str:
        if not self._ready:
            return f"# {LABEL}\nNot active: {self._reason}" if self._reason else ""
        boot = self._cli_json("brain", "boot", "-space", self._space, "-max-bytes", "1800")
        boot_md = str(boot.get("bootMarkdown") or "").strip() if boot.get("ok") else ""
        if not boot_md:
            boot_md = self._read_rel("BRAIN.md").strip()
        head = (
            f"# {LABEL} encrypted Git brain\n"
            f"Repository: {self._repo} (Space: {self._space})\n"
            "Edit Markdown brain files with normal file tools. Wrap secrets in `> [!LOCK]` callouts so "
            "nektar-memory siphons them into the CLKA Level-80 encrypted vault (`> [!LOCKED]` stub on disk). "
            "Use `nektar_memory` for FTS5 recall, sync, offline iLang checks, hand-off receipts, and verification."
        )
        if self._context != "primary":
            head += f"\nThis is a {self._context} run: read the brain, never write to it."
        if self._sync_gap_notice:
            head += f"\n> [!NOTE] {self._sync_gap_notice}"
        return f"{head}\n\n{boot_md}" if boot_md else head

    def prefetch(self, query: str, *, session_id: str = "") -> str:
        if not self._ready:
            return ""
        if not self._injected:
            self._injected = True
            self._current_sig = self._file_sig("handoff/CURRENT.md")
            parts: list[str] = []
            for rel in ENTRY_FILES:
                text = self._read_rel(rel).strip()
                if not text:
                    continue
                if rel == "memory/MEMORY.md" and len(text) > _MAX_INDEX_CHARS:
                    cut = text[:_MAX_INDEX_CHARS]
                    cut = cut[: cut.rfind("\n") + 1] or cut
                    text = cut + f"\n[index truncated at {_MAX_INDEX_CHARS} chars; read {rel} for full index]"
                parts.append(f"## {rel}\n{text}")
            self._last_recall = RecallStatus(provider_label=LABEL, count=len(parts)) if parts else None
            if not parts:
                return ""
            bundle = "\n\n".join([f"# {LABEL} brain · {self._space}", *parts])
            return bundle[:_MAX_BUNDLE_CHARS]

        chunks: list[str] = []
        hit_count = 0
        sig = self._file_sig("handoff/CURRENT.md")
        if sig and sig != self._current_sig:
            self._current_sig = sig
            chunks.append(f"# {LABEL}: handoff/CURRENT.md updated\n{self._read_rel('handoff/CURRENT.md').strip()}")
            hit_count += 1

        q = (query or "").strip()
        if q and not is_trivial_prompt(q):
            rec = self._cli_json(
                "recall",
                "-space",
                self._space,
                "-query",
                q[:240],
                "-limit",
                "5",
                timeout=_PREFETCH_TIMEOUT,
            )
            notes = rec.get("data") if isinstance(rec.get("data"), list) else rec.get("notes")
            if isinstance(notes, list) and notes:
                lines: list[str] = []
                for item in notes[:5]:
                    if not isinstance(item, dict):
                        continue
                    path = str(item.get("path") or f"{item.get('shard', self._space)}#{item.get('seq', '')}")
                    txt = str(item.get("text") or "").strip().replace("\r\n", "\n")
                    if len(txt) > 500:
                        txt = txt[:500] + "…"
                    lines.append(f"- **{path}** (seq #{item.get('seq', 0)}): {txt}")
                if lines:
                    chunks.append(f"# {LABEL} FTS5 recall\n" + "\n".join(lines))
                    hit_count += len(lines)

        self._last_recall = RecallStatus(provider_label=LABEL, count=hit_count) if hit_count else None
        return "\n\n".join(chunks)[:_MAX_RECALL_CHARS]

    def recall_status(self) -> Optional[RecallStatus]:
        return self._last_recall

    # -- turn capture, compaction & session end -----------------------------------------------

    def sync_turn(
        self,
        user_content: str,
        assistant_content: str,
        *,
        session_id: str = "",
        messages: Optional[list[dict[str, Any]]] = None,
        turn_author: Optional[dict[str, Any]] = None,
    ) -> None:
        if not self._writes_allowed():
            return
        text = (user_content or "").strip()
        if not text or (isinstance(turn_author, dict) and turn_author.get("is_bot")):
            return
        repo = self._repo
        space = self._space

        def _work() -> None:
            res = self._cli(
                "brain", "turn-sync",
                "-dir", str(repo),
                "-space", space,
                "-role", "owner",
                "-kind", "turn",
                "-client", "hermes",
                stdin_text=text,
            )
            if not res.get("ok"):
                logger.warning("nektar-memory: turn-sync failed: %s", res.get("error"))

        self._join(self._log_thread, 5.0)
        self._log_thread = spawn_context_thread(_work, name="nektar-memory-turn-sync")
        self._log_thread.start()

    def on_memory_write(
        self,
        action: str,
        target: str,
        content: str,
        metadata: Optional[dict[str, Any]] = None,
    ) -> None:
        if not self._writes_allowed() or not content or action not in {"add", "replace"}:
            return
        note = f"[hermes built-in memory {action} {target}] {content}"
        repo = self._repo
        space = self._space

        def _work() -> None:
            self._cli(
                "brain", "turn-sync",
                "-dir", str(repo),
                "-space", space,
                "-role", "agent",
                "-kind", "memory_write",
                "-client", "hermes",
                stdin_text=note,
            )

        thread = spawn_context_thread(_work, name="nektar-memory-mirror")
        thread.start()

    def on_pre_compress(self, messages: list[dict[str, Any]]) -> str:
        if not self._ready:
            return ""
        if self._writes_allowed():
            self._join(self._log_thread, 10.0)
            self._sync_and_commit("before compression")
            self._push_async()
        line = self._progress_line()
        if not line:
            return ""
        return f"{LABEL} hand-off; preserve done, next, and unverified verbatim in the summary:\n{line}"

    def on_session_end(self, messages: list[dict[str, Any]]) -> None:
        if not self._writes_allowed():
            return
        self._join(self._log_thread, 10.0)
        self._sync_and_commit("session end")
        handoff_file = self._repo / "handoff" / "CURRENT.md" if self._repo else None
        if handoff_file and handoff_file.is_file():
            cmd = ["brain", "handoff", "-space", self._space, "-file", str(handoff_file)]
            if self._auto_anchor_enabled():
                cmd.append("-anchor")
            self._cli(*cmd)
        self._push_remote()

    def on_delegation(self, task: str, result: str, *, child_session_id: str = "", **kwargs: Any) -> None:
        return None

    # -- tool interface -----------------------------------------------------------------------

    def get_tool_schemas(self) -> list[dict[str, Any]]:
        return [TOOL_SCHEMA] if self._ready or self._repo is None else []

    def handle_tool_call(self, tool_name: str, args: dict[str, Any], **kwargs: Any) -> str:
        try:
            from tools.registry import tool_error
        except Exception:
            def tool_error(msg: str) -> str:  # type: ignore[misc]
                return json.dumps({"error": msg}, ensure_ascii=False)

        if tool_name != TOOL_SCHEMA["name"]:
            return tool_error(f"Unknown tool: {tool_name}")
        if not self._ready:
            return tool_error(f"{LABEL} is not active: {self._reason}")
        action = str(args.get("action") or "").strip().lower()
        if action not in _ACTIONS:
            return tool_error(f"action must be one of {', '.join(_ACTIONS)}")
        if action in _WRITE_ACTIONS and not self._writes_allowed():
            return tool_error(f"{action} is refused in a {self._context} run: the brain is read-only here")
        try:
            res = self._dispatch_action(action, args)
        except Exception as exc:
            return tool_error(f"{action} failed: {exc}")
        if not res.get("ok", True):
            return tool_error(str(res.get("error") or res.get("output") or f"{action} failed"))
        return json.dumps(res, ensure_ascii=False)

    def _dispatch_action(self, action: str, args: dict[str, Any]) -> dict[str, Any]:
        space = str(args.get("space") or "").strip() or self._space
        if action == "recall":
            cmd = ["recall", "-space", space]
            if args.get("query"):
                cmd += ["-query", str(args["query"])]
            if args.get("at_commit"):
                cmd += ["-at", str(args["at_commit"])]
            limit = args.get("limit")
            if isinstance(limit, int) and limit > 0:
                cmd += ["-limit", str(limit)]
            return self._cli_json(*cmd)

        if action == "remember":
            text = str(args.get("text") or "").strip()
            if not text:
                return {"ok": False, "error": "remember requires text"}
            cmd = ["remember", "-space", space, "-text", text]
            if args.get("path"):
                cmd += ["-path", str(args["path"])]
            if args.get("message"):
                cmd += ["-message", str(args["message"])]
            if args.get("locked"):
                cmd.append("-locked")
            elif args.get("public"):
                cmd.append("-public")
            if args.get("anchor") or self._auto_anchor_enabled():
                cmd.append("-anchor")
            return self._cli_json(*cmd)

        if action == "sync":
            self._join(self._log_thread, 10.0)
            msg = str(args.get("message") or "").strip() or "milestone"
            synced = self._sync_and_commit(msg)
            pushed = self._push_remote()
            return {"ok": synced.get("ok", False), "sync": synced, "push": pushed}

        if action == "check":
            return self._cli_json("brain", "check", "-dir", str(self._repo))

        if action == "handoff":
            rel = str(args.get("path") or "handoff/CURRENT.md").strip()
            target = (self._repo / rel) if self._repo and not Path(rel).is_absolute() else Path(rel)
            cmd = ["brain", "handoff", "-space", space, "-file", str(target)]
            if args.get("anchor") or self._auto_anchor_enabled():
                cmd.append("-anchor")
            return self._cli_json(*cmd)

        if action == "verify":
            target = str(args.get("token") or args.get("path") or "").strip()
            if not target:
                return {"ok": False, "error": "verify requires token or path"}
            return self._cli_json("verify", target)

        if action == "ilang":
            sub = str(args.get("ilang_action") or "verify").strip().lower()
            if sub == "verify":
                return self._cli_json("ilang", "verify")
            if sub == "validate":
                rel = str(args.get("path") or "BRAIN.md").strip()
                target = (self._repo / rel) if self._repo and not Path(rel).is_absolute() else Path(rel)
                return self._cli_json("ilang", "validate", "-file", str(target))
            if sub == "lookup":
                q = str(args.get("query") or "").strip()
                cmd = ["ilang", "lookup", "-q", q]
                if isinstance(args.get("limit"), int) and args["limit"] > 0:
                    cmd += ["-limit", str(args["limit"])]
                return self._cli_json(*cmd)
            if sub == "fv5":
                vec = str(args.get("text") or "").strip()
                if not vec:
                    return {"ok": False, "error": "ilang fv5 requires JSON vector in text"}
                return self._cli_json("ilang", "fv5", "-vector", vec)
            return {"ok": False, "error": f"unsupported ilang_action {sub}"}

        if action == "doors":
            sub = str(args.get("doors_action") or "status").strip().lower()
            if sub not in ("status", "list"):
                return {"ok": False, "error": "doors_action must be status or list"}
            return self._cli_json("doors", sub, "-space", space)

        if action == "status":
            st = self._cli_json("status")
            return {
                "ok": True,
                "repo": str(self._repo),
                "space": self._space,
                "context": self._context,
                "binary": str(self._bin),
                "remote": self._remote_name(),
                "syncGap": self._sync_gap_notice or None,
                "progress": self._progress_line(),
                "node": st.get("data", st),
            }

        if action == "pull":
            pulled = self._pull_remote()
            if pulled.get("pulled"):
                self._cli("sync", "-space", space, str(self._repo))
            return {"ok": not pulled.get("error"), **pulled}

        return {"ok": False, "error": f"unknown action {action}"}

    # -- setup & profile configuration --------------------------------------------------------

    def get_config_schema(self) -> list[dict[str, Any]]:
        return [
            {
                "key": "repo",
                "description": (
                    f"Path to your encrypted Markdown brain folder (empty = <hermes_home>/{NAME}/brain)"
                ),
                "default": "",
            },
            {
                "key": "space",
                "description": "Space name inside nektar-memory (empty = derived from brain folder)",
                "default": "",
            },
            {
                "key": "remote",
                "description": (
                    "Optional remote URL: standard private Git URL (GitHub/GitLab) or sovereign "
                    "nektar://<hub>/<space> remote; leave empty for 100% local mode"
                ),
                "default": "",
            },
            {
                "key": "judge_url",
                "description": (
                    "Optional co-located nektar Robot Judge URL (e.g. http://127.0.0.1:18420); empty = standalone"
                ),
                "default": "",
            },
            {
                "key": "auto_anchor",
                "description": "Set 'true' to anchor hand-offs on BSV L1 immediately when wallet is funded (default false)",
                "default": "false",
            },
        ]

    def read_config_fields(self, hermes_home: str) -> dict[str, Any]:
        conf = self._conf(hermes_home)
        return {
            "repo": str(conf.get("repo") or ""),
            "space": str(conf.get("space") or ""),
            "remote": str(conf.get("remote") or ""),
            "judge_url": str(conf.get("judge_url") or ""),
            "auto_anchor": str(conf.get("auto_anchor") or "false").lower(),
        }

    def write_config_fields(self, values: dict[str, Any], hermes_home: str) -> None:
        self.save_config(values, hermes_home)

    def save_config(self, values: dict[str, Any], hermes_home: str) -> None:
        from hermes_cli.config import load_config, save_config

        config = load_config()
        memory = config.get("memory")
        if not isinstance(memory, dict):
            memory = {}
            config["memory"] = memory
        block = memory.get(NAME)
        if not isinstance(block, dict):
            block = {}
        for key in ("repo", "space", "remote", "judge_url", "binary"):
            if key in values:
                block[key] = str(values.get(key) or "").strip()
        if "auto_anchor" in values:
            raw_aa = values.get("auto_anchor")
            block["auto_anchor"] = raw_aa if isinstance(raw_aa, bool) else str(raw_aa).strip().lower() in ("1", "true", "yes")
        memory[NAME] = block
        save_config(config, merge_existing=True)

    def post_setup(self, hermes_home: str, config: Optional[dict[str, Any]] = None) -> None:
        """Bootstrap the pinned SHA-256-verified binary (if absent), install git-remote-nektar,
        initialize the local brain, and upgrade any legacy plaintext env/ledger.env into encrypted doors."""
        self._hermes_home = hermes_home
        bin_path = self._resolve_binary(hermes_home)
        if bin_path is None:
            print(f"  Downloading SHA-256-verified nektar-memory {PINNED_RELEASE_TAG} binary...")
            bin_path = install_pinned_binary(self._default_bin_dir(hermes_home))
        self._bin = bin_path
        # Install git-remote-nektar alongside nektar-memory so `nektar://` remotes work natively.
        self._cli("remote-install")

        repo = self._resolve_repo(hermes_home)
        space = self._resolve_space(repo, hermes_home)
        remote = str(self._conf(hermes_home).get("remote") or "").strip()
        self._repo = repo
        self._space = space

        if remote and not repo.exists() and shutil.which("git"):
            self._clone_remote(remote)
        if not _is_brain_dir(repo):
            self._cli("brain", "init", "-dir", str(repo), "-space", space)
        if shutil.which("git") and not (repo / ".git").exists():
            self._ensure_git_repo(remote)

        # Auto-upgrade any legacy plaintext env/ledger.env into encrypted bsecret:// + borg doors.
        ledger = repo / "env" / "ledger.env"
        if ledger.is_file():
            self._cli("doors", "import", "-space", space, "-file", str(ledger))

        print(f"\n  ✓ nektar-memory {VERSION} ready")
        print(f"    Binary: {bin_path}")
        print(f"    Brain:  {repo} (space: {space})")
        print("    Start a new Hermes session (or run `hermes gateway restart` if Hermes Desktop is open).\n")

    def backup_paths(self) -> list[str]:
        raw = str(self._conf().get("repo") or "").strip()
        if not raw:
            return []
        repo = _expand(raw)
        return [str(repo)] if repo.is_dir() else []

    # -- internal helpers ---------------------------------------------------------------------

    def _auto_anchor_enabled(self) -> bool:
        val = self._conf().get("auto_anchor", False)
        return val if isinstance(val, bool) else str(val).strip().lower() in ("1", "true", "yes")

    def _read_rel(self, rel: str) -> str:
        if self._repo is None:
            return ""
        p = self._repo / rel
        try:
            return p.read_text(encoding="utf-8", errors="replace") if p.is_file() else ""
        except OSError:
            return ""

    def _file_sig(self, rel: str) -> str:
        text = self._read_rel(rel)
        return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16] if text else ""

    def _progress_line(self) -> str:
        for line in self._read_rel("handoff/CURRENT.md").splitlines():
            if line.startswith("::PROGRESS{"):
                return line.strip()
        return ""

    def _env(self) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k in _ENV_KEEP or k.startswith(_ENV_PREFIXES)}
        env.setdefault("GIT_TERMINAL_PROMPT", "0")
        env.setdefault("GIT_SSH_COMMAND", "ssh -o BatchMode=yes")
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        if self._bin is not None:
            bin_dir = str(self._bin.parent)
            cur_path = env.get("PATH", "")
            if bin_dir not in cur_path.split(os.pathsep):
                env["PATH"] = f"{bin_dir}{os.pathsep}{cur_path}" if cur_path else bin_dir
        judge_url = str(self._conf().get("judge_url") or "").strip()
        if judge_url:
            env["NEKTAR_JUDGE_URL"] = judge_url
        entry = "'" + f"core.hooksPath={NO_HOOKS_DIR}".replace("'", "'\\''") + "'"
        env["GIT_CONFIG_PARAMETERS"] = (env.get("GIT_CONFIG_PARAMETERS", "").strip() + " " + entry).strip()
        return env

    def _cli(
        self,
        *args: str,
        stdin_text: Optional[str] = None,
        timeout: int = _CLI_TIMEOUT,
    ) -> dict[str, Any]:
        if self._bin is None:
            return {"ok": False, "error": "nektar-memory binary not resolved"}
        cmd = [str(self._bin), *args]
        run_kwargs: dict[str, Any] = {"input": stdin_text} if stdin_text is not None else {"stdin": subprocess.DEVNULL}
        with self._lock:
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=str(self._repo) if self._repo and self._repo.is_dir() else None,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout,
                    env=self._env(),
                    check=False,
                    **run_kwargs,
                )
            except subprocess.TimeoutExpired:
                return {"ok": False, "error": f"nektar-memory {args[0]} timed out after {timeout}s"}
            except OSError as exc:
                return {"ok": False, "error": str(exc)}
        out = (proc.stdout or "").strip()
        err = (proc.stderr or "").strip()
        return {"ok": proc.returncode == 0, "exit": proc.returncode, "output": out, "error": err if proc.returncode else ""}

    def _cli_json(self, *args: str, timeout: int = _CLI_TIMEOUT) -> dict[str, Any]:
        raw = self._cli(*args, timeout=timeout)
        if not raw.get("ok"):
            return raw
        out = str(raw.get("output") or "").strip()
        if not out:
            return {"ok": True}
        try:
            parsed = json.loads(out)
            if isinstance(parsed, dict):
                parsed.setdefault("ok", True)
                return parsed
            return {"ok": True, "data": parsed}
        except ValueError:
            return {"ok": True, "output": out}

    def _git(self, *args: str, timeout: int = _GIT_TIMEOUT) -> subprocess.CompletedProcess[str]:
        assert self._repo is not None
        return subprocess.run(
            ["git", *_NO_HOOKS_ARGS, "-C", str(self._repo), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=self._env(),
            stdin=subprocess.DEVNULL,
            check=False,
        )

    def _ensure_git_repo(self, remote: str) -> None:
        if self._repo is None:
            return
        self._git("init", "-q")
        self._git("remote", "add", "nektar", f"nektar://{self._space}")
        if remote:
            if remote.startswith("nektar://"):
                self._git("remote", "set-url", "nektar", remote)
            else:
                self._git("remote", "add", "origin", remote)

    def _clone_remote(self, remote: str) -> None:
        if self._repo is None:
            return
        self._repo.parent.mkdir(parents=True, exist_ok=True)
        try:
            proc = subprocess.run(
                ["git", *_NO_HOOKS_ARGS, "clone", "-q", remote, str(self._repo)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=180,
                env=self._env(),
                stdin=subprocess.DEVNULL,
                check=False,
            )
            if proc.returncode != 0:
                logger.warning("nektar-memory: clone %s failed: %s", remote, (proc.stderr or proc.stdout).strip())
        except (subprocess.TimeoutExpired, OSError) as exc:
            logger.warning("nektar-memory: clone %s failed: %s", remote, exc)

    def _remote_name(self) -> str:
        if self._repo is None or not (self._repo / ".git").exists() or not shutil.which("git"):
            return ""
        try:
            proc = self._git("remote", timeout=15)
        except (subprocess.TimeoutExpired, OSError):
            return ""
        names = [n.strip() for n in proc.stdout.splitlines() if n.strip()]
        if "origin" in names:
            return "origin"
        if "nektar" in names:
            return "nektar"
        return names[0] if names else ""

    def _sync_and_commit(self, reason: str) -> dict[str, Any]:
        if self._repo is None:
            return {"ok": False, "error": "no brain bound"}
        # 1. Always run mdsync first so > [!LOCK] blocks are encrypted to CLKA L80 before any git add/commit!
        res = self._cli_json("sync", "-space", self._space, str(self._repo))
        if (self._repo / ".git").exists() and shutil.which("git"):
            with self._lock:
                st = self._git("status", "--porcelain", timeout=20)
                if st.returncode == 0 and st.stdout.strip():
                    self._git("add", "-A", "--", "BRAIN.md", "handoff", "soul", "memory", "log", timeout=20)
                    msg = f"nektar-memory ({reason}): Hermes session {self._session_id[:8]}"
                    self._git("commit", "-q", "--no-verify", "-m", msg, timeout=30)
        return res

    def _check_remote_sync_gap(self) -> dict[str, Any]:
        """Mem-Forever v3.4.0 local-first cross-check: fetch remote metadata without modifying
        local files or HEAD, reporting remote-only commits as a sync gap."""
        remote = self._remote_name()
        if not remote:
            return {"status": "no_remote"}
        with self._lock:
            url_proc = self._git("remote", "get-url", remote, timeout=15)
            remote_url = (url_proc.stdout or "").strip() if url_proc.returncode == 0 else ""
            if remote_url.lower().startswith(("nektar://", "nektar+")):
                return {"status": "filtered_remote", "remote": remote}
            try:
                f_proc = self._git("fetch", "-q", remote, timeout=30)
            except (subprocess.TimeoutExpired, OSError):
                return {"status": "offline", "remote": remote}
            if f_proc.returncode != 0:
                return {"status": "offline", "remote": remote}
            b_proc = self._git("rev-parse", "--abbrev-ref", "HEAD", timeout=10)
            branch = (b_proc.stdout or "").strip() if b_proc.returncode == 0 else "main"
            if not branch or branch == "HEAD":
                branch = "main"
            ref = f"{remote}/{branch}"
            c_proc = self._git("rev-list", "--left-right", "--count", f"HEAD...{ref}", timeout=15)
            if c_proc.returncode != 0:
                return {"status": "no_remote_ref", "remote": remote}
            parts = (c_proc.stdout or "").strip().split()
            ahead = int(parts[0]) if len(parts) == 2 and parts[0].isdigit() else 0
            behind = int(parts[1]) if len(parts) == 2 and parts[1].isdigit() else 0
        if behind > 0 and ahead == 0:
            return {
                "status": "remote_ahead",
                "remote": remote,
                "ahead": ahead,
                "behind": behind,
                "notice": (
                    f"Sync gap: remote {ref} has {behind} commit(s) not on this machine. "
                    "Local memory kept authoritative (v3.4 local-first); review before pulling."
                ),
            }
        if behind > 0 and ahead > 0:
            return {
                "status": "diverged",
                "remote": remote,
                "ahead": ahead,
                "behind": behind,
                "notice": (
                    f"Sync gap: local brain (+{ahead}) and remote {ref} (+{behind}) diverged. "
                    "Local memory kept authoritative (never overwrite blindly)."
                ),
            }
        return {"status": "local_ahead" if ahead > 0 else "in_sync", "remote": remote, "ahead": ahead, "behind": behind}

    def _pull_remote(self) -> dict[str, Any]:
        remote = self._remote_name()
        if not remote:
            return {"skipped": "no remote"}
        with self._lock:
            try:
                proc = self._git("pull", "--ff-only", "-q", remote)
            except (subprocess.TimeoutExpired, OSError) as exc:
                return {"error": f"git pull --ff-only failed: {exc}"}
            if proc.returncode != 0:
                return {
                    "error": (proc.stderr or proc.stdout).strip()
                    or f"git pull --ff-only exited {proc.returncode} (local and remote diverged; kept local memory authoritative)"
                }
            self._sync_gap_notice = ""
            return {"pulled": True, "remote": remote}

    def _push_remote(self) -> dict[str, Any]:
        remote = self._remote_name()
        if not remote:
            return {"skipped": "no remote"}
        # For non-nektar:// remotes (e.g. GitHub), run fail-closed pre-push-check so plaintext secrets never leak.
        url_proc = self._git("remote", "get-url", remote, timeout=15)
        remote_url = (url_proc.stdout or "").strip() if url_proc.returncode == 0 else ""
        if remote_url and not remote_url.startswith("nektar://"):
            guard = self._cli("brain", "pre-push-check", "-dir", str(self._repo), "-remote", remote_url)
            if not guard.get("ok"):
                return {"error": guard.get("error") or "pre-push-check blocked push to remote"}
        with self._lock:
            try:
                proc = self._git("push", "-q", "--no-verify", remote)
            except (subprocess.TimeoutExpired, OSError) as exc:
                return {"error": f"git push failed: {exc}"}
        if proc.returncode != 0:
            return {"error": (proc.stderr or proc.stdout).strip() or f"git push exited {proc.returncode}"}
        return {"pushed": True, "remote": remote}

    def _push_async(self) -> None:
        if not self._remote_name():
            return
        self._join(self._push_thread, 5.0)
        self._push_thread = spawn_context_thread(self._push_remote, name="nektar-memory-push")
        self._push_thread.start()

    @staticmethod
    def _join(thread: Optional[threading.Thread], timeout: float) -> None:
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)


def register(ctx: Any) -> None:
    """Hermes Agent plugin entry point: registers NektarMemoryProvider and bundled SKILL.md."""
    ctx.register_memory_provider(NektarMemoryProvider())
    skill = Path(__file__).parent / "skills" / "nektar-memory" / "SKILL.md"
    register_skill = getattr(ctx, "register_skill", None)
    if register_skill is None or not skill.is_file():
        return
    try:
        register_skill(
            NAME,
            skill,
            "Encrypted, Git-versioned Markdown brain with [!LOCK] CLKA L80 vault siphoning, "
            "FTS5 recall, offline MIT iLang v5.0, and signed nektarr1.* receipts.",
        )
    except Exception as exc:
        logger.debug("nektar-memory: skill registration skipped: %s", exc)

"""Unit tests for the nektar-memory Hermes Agent MemoryProvider plugin."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERMES_AGENT_ROOT = Path(os.environ.get("LOCALAPPDATA", "")) / "hermes" / "hermes-agent"
if HERMES_AGENT_ROOT.is_dir() and str(HERMES_AGENT_ROOT) not in sys.path:
    sys.path.insert(0, str(HERMES_AGENT_ROOT))

PLUGIN_DIR = Path(__file__).resolve().parent


def _load_plugin_module():
    spec = importlib.util.spec_from_file_location("nektar_memory_hermes_plugin", PLUGIN_DIR / "__init__.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestNektarMemoryHermesPlugin(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_plugin_module()

    def test_register_registers_provider_and_skill(self) -> None:
        registered_providers = []
        registered_skills = []

        ctx = SimpleNamespace(
            register_memory_provider=lambda p: registered_providers.append(p),
            register_skill=lambda name, path, desc: registered_skills.append((name, Path(path), desc)),
        )
        self.mod.register(ctx)
        self.assertEqual(len(registered_providers), 1)
        self.assertEqual(registered_providers[0].name, "nektar-memory")
        self.assertEqual(len(registered_skills), 1)
        self.assertEqual(registered_skills[0][0], "nektar-memory")
        self.assertTrue(registered_skills[0][1].is_file())

    def test_env_strips_llm_api_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / ("nektar-memory.exe" if os.name == "nt" else "nektar-memory")
            fake_bin.write_text("stub", encoding="utf-8")
            prov = self.mod.NektarMemoryProvider(settings={"repo": tmp, "binary": str(fake_bin)})
            prov._bin = fake_bin
            with mock.patch.dict(
                os.environ,
                {
                    "OPENAI_API_KEY": "placeholder-should-not-leak",
                    "ANTHROPIC_API_KEY": "placeholder-should-not-leak",
                    "NEKTAR_NETWORK": "memory",
                },
                clear=False,
            ):
                env = prov._env()
            self.assertNotIn("OPENAI_API_KEY", env)
            self.assertNotIn("ANTHROPIC_API_KEY", env)
            self.assertEqual(env.get("NEKTAR_NETWORK"), "memory")
            self.assertIn("core.hooksPath=", env.get("GIT_CONFIG_PARAMETERS", ""))

    def test_subagent_context_blocks_write_actions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "brain"
            (repo / "handoff").mkdir(parents=True)
            (repo / "BRAIN.md").write_text("# Brain\n", encoding="utf-8")
            (repo / "handoff" / "CURRENT.md").write_text("::PROGRESS{date:2026-12-14|done:init|next:work|unverified:none}\n", encoding="utf-8")
            fake_bin = Path(tmp) / ("nektar-memory.exe" if os.name == "nt" else "nektar-memory")
            fake_bin.write_text("stub", encoding="utf-8")

            prov = self.mod.NektarMemoryProvider(settings={"repo": str(repo), "space": "test-brain", "binary": str(fake_bin)})
            prov.initialize("sess-1", hermes_home=tmp, agent_context="subagent")
            self.assertTrue(prov._ready)
            self.assertFalse(prov._writes_allowed())

            res = json.loads(prov.handle_tool_call("nektar_memory", {"action": "remember", "text": "nope"}))
            self.assertIn("error", res)
            self.assertIn("read-only", res["error"])

    def test_first_prefetch_and_fts_recall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "brain"
            (repo / "handoff").mkdir(parents=True)
            (repo / "soul").mkdir(parents=True)
            (repo / "memory").mkdir(parents=True)
            (repo / "BRAIN.md").write_text("# My Brain\n", encoding="utf-8")
            (repo / "handoff" / "CURRENT.md").write_text("::PROGRESS{date:2026-12-14|done:setup|next:ship|unverified:none}\n", encoding="utf-8")
            (repo / "soul" / "soul.md").write_text("# Owner\nPrefers concise diffs.\n", encoding="utf-8")
            (repo / "memory" / "MEMORY.md").write_text("- arch.md: 3-repo DRY split\n", encoding="utf-8")
            fake_bin = Path(tmp) / ("nektar-memory.exe" if os.name == "nt" else "nektar-memory")
            fake_bin.write_text("stub", encoding="utf-8")

            prov = self.mod.NektarMemoryProvider(settings={"repo": str(repo), "space": "demo", "binary": str(fake_bin)})
            with mock.patch.object(prov, "_cli", return_value={"ok": True, "output": "{}"}):
                prov.initialize("sess-2", hermes_home=tmp, agent_context="primary")

            first = prov.prefetch("hello")
            self.assertIn("handoff/CURRENT.md", first)
            self.assertIn("soul/soul.md", first)
            self.assertIn("memory/MEMORY.md", first)
            self.assertIsNotNone(prov.recall_status())

            with mock.patch.object(
                prov,
                "_cli_json",
                return_value={"ok": True, "data": [{"shard": "demo", "seq": 3, "path": "memory/arch.md", "text": "Use nektar-core."}]},
            ):
                second = prov.prefetch("how is nektar-core structured?")
            self.assertIn("FTS5 recall", second)
            self.assertIn("Use nektar-core.", second)

    def test_verify_sha256_helper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "sample.bin"
            f.write_bytes(b"nektar-memory-test")
            want = hashlib.sha256(b"nektar-memory-test").hexdigest()
            self.assertTrue(self.mod._verify_sha256(f, want))
            self.assertFalse(self.mod._verify_sha256(f, "0" * 64))

    def test_v34_local_first_initialize_reports_sync_gap_without_pulling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "brain"
            (repo / ".git").mkdir(parents=True)
            (repo / "handoff").mkdir(parents=True)
            (repo / "BRAIN.md").write_text("# Local Brain\n", encoding="utf-8")
            (repo / "handoff" / "CURRENT.md").write_text(
                "::PROGRESS{date:2026-12-14|done:local|next:task|unverified:none}\n",
                encoding="utf-8",
            )
            fake_bin = Path(tmp) / ("nektar-memory.exe" if os.name == "nt" else "nektar-memory")
            fake_bin.write_text("stub", encoding="utf-8")

            prov = self.mod.NektarMemoryProvider(
                settings={"repo": str(repo), "space": "demo", "remote": "https://github.com/u/brain.git", "binary": str(fake_bin)}
            )
            git_calls = []

            def fake_git(*args: str, timeout: int = 30):
                git_calls.append(args)
                if args == ("remote",):
                    return SimpleNamespace(returncode=0, stdout="origin\n", stderr="")
                if args[:2] == ("remote", "get-url"):
                    return SimpleNamespace(returncode=0, stdout="https://github.com/u/brain.git\n", stderr="")
                if args[:1] == ("fetch",):
                    return SimpleNamespace(returncode=0, stdout="", stderr="")
                if args[:2] == ("rev-parse", "--abbrev-ref"):
                    return SimpleNamespace(returncode=0, stdout="main\n", stderr="")
                if args[:3] == ("rev-list", "--left-right", "--count"):
                    return SimpleNamespace(returncode=0, stdout="0\t2\n", stderr="")
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            with mock.patch.object(prov, "_cli", return_value={"ok": True, "output": "{}"}), mock.patch.object(
                prov, "_git", side_effect=fake_git
            ):
                prov.initialize("sess-v34", hermes_home=tmp, agent_context="primary")
                sys_block = prov.system_prompt_block()

            self.assertFalse(any(c and c[0] == "pull" for c in git_calls), f"initialize must never auto-pull: {git_calls}")
            self.assertTrue(any(c and c[0] == "fetch" for c in git_calls), f"expected non-destructive git fetch: {git_calls}")
            self.assertIn("Sync gap:", sys_block)
            self.assertIn("v3.4 local-first", sys_block)


if __name__ == "__main__":
    unittest.main()

# Changelog

All notable changes to `nektar-memory` are documented in this file.
Product release version stays at **`0.1.0`** until explicitly bumped.

## [0.1.0] — Current Release

- **Automatic Work Proof & Zero-Config Setup:** `<20 ms` hooks classify research reads, file edits, and test pass/fail results and deterministically auto-promote completed verified agent work (with a 5-minute `GraceQueue` undo window and signed `nektarr1.*` receipt) — no manual *"please save"*. Single-command `nektar-memory setup` starts the detached local daemon (`up`/`down` + lazy hook/MCP auto-start) and auto-wires Claude Code, Cursor, Codex, OpenBot (per-agent `.mcp.json` + hooks), Hermes, and Gemini.
- **Secret-Safe Share Preview & 1-Click Proof Cards:** `nektar-memory share` (`-preview`, `POST /v1/share`, `POST /v1/share/preview`, MCP `memory(action="share")`) shows a clear *Shared vs. Private* preview, auto-scrubs API keys into Secret Doors, strips local home paths, keeps `> [!LOCK]` blocks encrypted on-device, and emits zero-upload `https://nektar.run/verify#archive=...` links and standalone offline `.proof.html` cards.
- **60-Second Two-Agent Demo & Streamlined Everyday CLI:** `nektar-memory demo` showcases Agent A -> Agent B verified memory reuse in milliseconds; `nektar-memory recent` (`today`) summarizes captured work logs and estimated steps saved; default `--help` surfaces 8 everyday commands (`help --all` preserves all advanced/plumbing subcommands).
- **Encrypted, Git-Versioned Markdown Memory (`CGO_ENABLED=0`):** Fast local SQLite FTS5 search (~10 ms), CommonMark AST section diffing, `> [!LOCK]` CLKA v3 Level-80 vault siphoning, signed `nektarr1.*` receipts, and offline-verifiable `.zip` archives.
- **Hermes Agent Plugin (`integrations/hermes`) & IDE Docking:** 1-line Hermes `MemoryProvider` setup with Owner-only `sync_turn`, `{{UNHARVESTED}}` accidental secret masking, `on_pre_compress` `::PROGRESS` survival, subagent read-only fence (`NEKTAR_SUBAGENT=1`), and `nektar-memory dock` for Claude Code, Cursor, Codex, and Gemini.
- **Secret Doors, Private Git Sync & Push Guard:** `doors harvest` (`bsecret://` + `borg` + 256-bit `RevocationSMTRoot`), `git-remote-nektar` (`nektar://`), `brain sign-handoff` with monotonic `handoff_seq`, and `brain install-push-guard`.
- **100% Offline MIT iLang v5.0 & Hygiene:** Shared `nektar-core/ilangcore` validator/fixed-point `f_v5`, zero-trust `sync-ilang` to the `nektar` Judge, DeepSeek importer, and sync-gap detection.
- **Free 0-Sat Multi-Hub Failover:** Automatic 20s 32-byte Merkle root timestamping (`overlay.nektar.run` -> `overlay2.nektar.run`) with post-mining BUMP settlement upgrades.

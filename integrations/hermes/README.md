# `nektar-memory` Plugin for Hermes Agent

Encrypted, Git-versioned Markdown memory for **Hermes Agent** (`>=0.23.0`), powered by the single static Go binary [`nektar-memory`](https://github.com/kryptokrates/nektar-memory) (`v0.3.4`).

## What You Get in Plain English

- **Fast local Markdown memory (~10 ms search):** Stores your notes in a clean local Git folder (`BRAIN.md`, `handoff/CURRENT.md`, `soul/`, `memory/`, `log/`) — no separate background daemon required.
- **Lock private paragraphs (`> [!LOCK]`):** Any `> [!LOCK]` block in your Markdown is automatically encrypted into your local vault and replaced on disk with a safe `> [!LOCKED]` marker.
- **Free to start (zero wallet or API keys required):** Everything works offline first. When online, a 32-byte fingerprint (never your notes) is timestamped for free with automatic 2-hub Mainnet failover (`https://overlay.nektar.run` → `https://overlay2.nektar.run`).
- **Flexible sync:** Stay 100% local, sync with a private Git repo (protected by a push guard against public leaks), or sync encrypted notes via `nektar://<hub>/<space>` without GitHub.
- **Safe alongside `nektar` Safety Rules:** Pairs cleanly with the [`nektar`](https://github.com/kryptokrates/nektar) tool blocker and 2-of-2 Spend Vaults with zero config collisions.

## Install & Setup (1 Line)

```bash
hermes plugins install kryptokrates/nektar-memory#integrations/hermes --enable && hermes memory setup nektar-memory
```

During `hermes memory setup nektar-memory`:
- Leave `repo` blank to create a fresh encrypted folder at `<hermes_home>/nektar-memory/brain`, or point to an existing Markdown folder.
- Leave `remote` blank for local-only mode, or enter a private Git URL or `nektar://<hub>/<space>` URL.
- If `nektar-memory` is not already installed on `PATH`, setup automatically downloads the **SHA-256-verified `v0.3.4` binary** into `<hermes_home>/nektar-memory/bin/` and installs `git-remote-nektar`.

## Built-in Safety Safeguards

- **Zero API-key leakage:** Every `git` and `nektar-memory` subprocess runs with a stripped environment — Hermes LLM API keys are never passed.
- **No malicious Git hooks:** Every `git` command disables untrusted repository hooks (`core.hooksPath=<plugin>/no-hooks`).
- **Subagent & cron read-only fence:** Background subagents and scheduled jobs can read memory but cannot overwrite or push changes.
- **Honesty rule:** Receipts and signed `.zip` archives prove a note was **saved, unaltered, and existed by its timestamp** — never that the content is objectively true in the real world.

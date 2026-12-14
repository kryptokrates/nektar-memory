# `nektar-memory` Plugin for Hermes Agent

Encrypted, Git-versioned Markdown brain (`MemoryProvider`) for **Hermes Agent** (`>=0.23.0`), powered by the single zero-CGO Go binary [`nektar-memory`](https://github.com/kryptokrates/nektar-memory).

- **Zero background daemon required:** Runs directly against your local brain directory (default `<hermes_home>/nektar-memory/brain`) and local `nektar-memory` binary.
- **Mem-Forever compatible layout:** `BRAIN.md`, `handoff/CURRENT.md`, `soul/soul.md`, `soul/agent.md`, `memory/MEMORY.md`, and `log/YYYY-MM-DD.md`.
- **`[!LOCK]` CLKA v3 Level-80 vault siphoning:** Any `> [!LOCK]` callout in Markdown is atomically encrypted into the local vault and replaced on disk with a tamper-evident `> [!LOCKED]` stub.
- **Zero-cost offline-first:** Local encrypted Git-DAG + FTS5 recall + signed `nektarr1.*` receipts + 100% offline MIT iLang v5.0 work with **0 sats** and zero cloud API keys. BSV L1 anchoring defaults to 0-sat BRC-104 Sponsored Notarization with automatic 2-hub failover (`overlay.nektar.run` → `overlay2.nektar.run`, sending only a 32-byte Merkle root; opt out via `NEKTAR_NOTARIZE_URL=off`). For self-funded anchoring, send BSV directly to your node's P2PKH address (`nektar wallet address`) and run `nektar wallet sync` (BSV Desktop 1-click bridge is an optional convenience).
- **Flexible remote sync:** Keep your brain 100% local, sync with a private Git repo (GitHub/GitLab — with fail-closed push guard), or replicate encrypted capsules to a sovereign LightBSV Hub via `git-remote-nektar` (`nektar://<hub>/<space>`).
- **Composable with `nektar` Robot Judge:** Optionally pair with the [`nektar`](https://github.com/kryptokrates/nektar) Hermes plugin (`pre_tool_call` fail-closed policy gate & Spend Vaults) without tool or config collisions.

## Install & Setup

```bash
# 1. Install the plugin from GitHub (or curated Hermes catalog once listed)
hermes plugins install kryptokrates/nektar-memory#integrations/hermes --enable

# 2. Configure nektar-memory as your Hermes external memory provider
hermes memory setup
```

During `hermes memory setup`:
- Leave `repo` blank to create an encrypted local brain at `<hermes_home>/nektar-memory/brain`, or point to an existing Markdown / Mem-Forever folder.
- Leave `remote` blank for local-only mode, or enter a private Git URL or `nektar://<hub>/<space>` URL.
- If `nektar-memory` is not already on `PATH`, setup downloads the **pinned release binary verified against hardcoded SHA-256 checksums** into `<hermes_home>/nektar-memory/bin/` and installs `git-remote-nektar`.

## Security & Disclosure

- Every `git` and `nektar-memory` subprocess receives a stripped minimal environment (`PATH`, `HOME`, locale, `GIT_*`, `SSH_*`, `GPG_*`, `NEKTAR_*`) — Hermes LLM API keys are never passed.
- Every `git` call passes `-c core.hooksPath=<plugin>/no-hooks` so repository hooks inside a cloned brain never run.
- Subagent and cron runs have read-only access to the brain and cannot write or push.
- Proofs verify **recorded + unaltered + existed by anchor time** — never objective real-world truth.

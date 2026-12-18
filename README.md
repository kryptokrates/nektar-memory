# nektar-memory

**Encrypted, Git-versioned Markdown memory for AI agents — works with Hermes, Claude, Cursor, Codex, and Gemini.**

`nektar-memory` gives any AI agent a fast, local Markdown memory folder with full Git history, ~10 ms search, `> [!LOCK]` encryption for private paragraphs, automatic accidental-secret sweeping, and tamper-proof `.zip` backups you can verify offline — **free to start with zero wallet setup**. See [CHANGELOG.md](CHANGELOG.md) for release notes.

> **Want hard AI safety rules, tool blockers, 2-of-2 spend vaults, or to run your own Hub?**
> Pair with **[`nektar`](https://github.com/kryptokrates/nektar)** — full plain-English docs at **[https://nektar.run/docs](https://nektar.run/docs)**.

<p align="center">
  <a href="https://nektar.run"><strong>nektar.run</strong></a> &middot;
  <a href="https://nektar.run/docs#brain"><strong>Plain-English Memory Docs</strong></a> &middot;
  <a href="https://nektar.run/verify"><strong>Offline Archive Verifier</strong></a> &middot;
  <a href="integrations/hermes/README.md"><strong>Hermes Plugin Guide</strong></a> &middot;
  <a href="https://github.com/kryptokrates/nektar"><strong>nektar (Rules &amp; Hubs)</strong></a> &middot;
  <a href="https://github.com/kryptokrates/nektar-core"><strong>nektar-core</strong></a>
</p>

---

## Quickstart (Pick Your Setup)

### Option 1 — Hermes Agent (1-Line Install)

```bash
hermes plugins install kryptokrates/nektar-hermes --enable
```

- Installs the single unified Nektar plugin for Hermes, then run `/nektar connect` inside Hermes to wire local `nektar-memory` (`127.0.0.1:18422`) with zero duplicate tools.
- Stores your Markdown brain locally (including Obsidian vaults), searches in ~10 ms, protects private `> [!LOCK]` paragraphs at CLKA Level 80, supports full Git-DAG branching/diff/merge/tags, and promotes Markdown policies directly to the Nektar Robot Judge.
- See [nektar-hermes](https://github.com/kryptokrates/nektar-hermes) and [integrations/hermes/README.md](integrations/hermes/README.md) for details.

### Option 2 — Claude Code, Cursor, Codex, Gemini, or Standalone CLI

```bash
# Build from source (Go 1.27+, zero CGO) or grab a release binary from GitHub Releases
CGO_ENABLED=0 go build -o nektar-memory ./cmd/nektar-memory

# 1. Save a note & search it locally (~10 ms)
nektar-memory remember -space work -title "API conventions" -text "Always use UTC timestamps in JSON payloads."
nektar-memory recall -space work -query "UTC timestamps"

# 2. Export a tamper-proof .zip backup and verify it 100% offline
nektar-memory repo export -space work -out work-backup.zip
nektar-memory verify work-backup.zip

# 3. Connect to Claude, Cursor, Codex, or Gemini via MCP + hooks
nektar-memory serve
nektar-memory dock apply -clients claude,cursor,codex
```

---

## Everyday Features in Plain English

- **Lock private paragraphs (`> [!LOCK]`):** Wrap any private detail in a Markdown lock callout:
  ```markdown
  > [!LOCK]
  > Private note or secret that stays encrypted at rest and hidden from untrusted agents.
  ```
  `nektar-memory` automatically encrypts it into your local vault and replaces the file text with a safe `> [!LOCKED]` marker.
- **Sweep accidental API keys into Secret Doors:** Run `nektar-memory doors harvest -dir ./my-brain` to move accidental passwords or tokens out of your Markdown files into encrypted Secret Doors (`{{DOOR_NAME}}`).
- **Protect against accidental public GitHub pushes:** Run `nektar-memory brain install-push-guard -dir ./my-brain` to block pushes to public GitHub/Gitee repos and scan every commit for leaked secrets.
- **Auto-capture coding sessions (`sessions` / `ask`):** Once wired via `nektar-memory dock`, `<20 ms` hooks automatically summarize completed Claude Code, Cursor, Codex, and Gemini coding sessions (goal, files touched, commands, outcome — scrubbed of secrets) into a separate local FTS5 session index without cluttering your Markdown vault unless you promote a session.
- **Obsidian `[[wikilink]]` graph & zero-LLM `brain consolidate`:** Traverse 1-hop `[[wikilinks]]`, backlinks, and `#tags` via `nektar-memory recall -graph`, and audit near-duplicate notes, conflicting `::FACT` values, and broken links offline via `nektar-memory brain consolidate`.
- **Sync privately without GitHub (`nektar://`):** Run `nektar-memory remote-install` once, then use standard `git push` and `git clone` against encrypted `nektar://<space>` addresses.
- **Free 0-sat automatic timestamping (2-hub failover):** By default, every 20 seconds only a 32-byte fingerprint of your latest changes (never your notes) is timestamped for free via two live Mainnet Hubs with automatic failover:
  `https://overlay.nektar.run` (Hetzner) → `https://overlay2.nektar.run` (GCP).
  *(Set `NEKTAR_SPONSOR_RELAYS` to point to your own Hub(s), or use `--network memory` for 100% offline local-only mode.)*
- **Optional self-funding:** If you want to pay for your own direct on-chain timestamps instead of using free Hub sponsorship, send a small amount to `nektar-memory wallet address` and run `nektar-memory wallet sync`.

---

## Command & MCP Cheat Sheet

| Command | Plain-English Purpose |
|---|---|
| `nektar-memory remember` / `recall` | Save Markdown notes and search them locally in ~10 ms (`-graph` for 1-hop `[[wikilinks]]`, `-sessions` for coding sessions). |
| `nektar-memory ask` / `sessions` | Search notes + `[[wikilinks]]` + auto-captured coding sessions together, or list/promote/forget sessions. |
| `nektar-memory ground` | Verify claims strictly against cited notes and emit a signed receipt token. |
| `nektar-memory repo export` / `repo anchor` / `verify` | Timestamp notes, export a readable signed `.zip` archive, and verify it offline (also works at [nektar.run/verify](https://nektar.run/verify)). |
| `nektar-memory serve` / `mcp` / `dock` | Run the local server (`:18422`), 6-tool MCP server (`remember`, `recall`, `groundedAnswer`, `verify`, `memory`, `ilang`), and 1-command IDE wiring. |
| `nektar-memory brain` | Initialize a structured Markdown brain, run zero-LLM duplicate/conflict checks (`consolidate`), sign task handoffs (`sign-handoff`), and install the public-repo push guard. |
| `nektar-memory doors` | Harvest accidental secrets into encrypted Secret Doors (`bsecret://`), enroll/revoke devices, and unlock secrets on demand. |
| `nektar-memory remote-install` | Install `git-remote-nektar` so standard `git push` / `git clone` works with encrypted `nektar://` remotes. |
| `nektar-memory ilang` | Validate compact structured memory blocks (MIT iLang v5.0) 100% offline. |

### For Hub Operators

Want to host your own Hub for your team's `nektar-memory` clients? See the **Run Your Own Nektar Hub** guide in **[`nektar`](https://github.com/kryptokrates/nektar#for-hub-operators-run-your-own-nektar-hub)** or **[https://nektar.run/docs#hub-operators](https://nektar.run/docs#hub-operators)** (`nektar hub up --domain ...` + OpenTofu IaC for Hetzner and GCP).

---

## How `nektar-memory` + `nektar` Compare

| Capability | Plain Markdown / Obsidian / Git Vaults | Local Session Indexers (`shmem`, Basic Memory) | LLM Graph / Reflective Memory (`GBrain`, Hindsight, Honcho, Cognee) | `nektar-memory` (+ `nektar`) |
|---|---|---|---|---|
| **Local-first single binary, zero Postgres/Docker** | Yes (files only) | Yes | Often requires Postgres/pgvector/graph DB + background LLM API calls | **Yes** (single zero-CGO Go binary, ~10 ms SQLite FTS5) |
| **Passive coding-session capture & `[[wikilink]]` graph** | Manual notes / Obsidian links | Session capture (`shmem`) or wikilinks (Basic Memory) | LLM entity graphs + nightly summarization | **Both** (`<20 ms` hook session capsules + 1-hop `[[wikilinks]]`/backlinks + zero-LLM `brain consolidate`) |
| **Paragraph encryption (`> [!LOCK]`), Secret Doors & push guard** | Plaintext at rest | Plaintext at rest | Plaintext DB / cloud storage | **Built-in** (CLKA v3 L80 vault, `doors harvest`, encrypted `nektar://` Git sync) |
| **Signed multi-agent handoffs & hard tool/spend enforcement** | Advisory prose only | Advisory prose only | Advisory prose (subject to background LLM drift) | **Cryptographically signed handoffs + deterministic `nektar` allow/deny gates & offline `.receipt.json` proofs** |

---

## Honesty Rule

> [!IMPORTANT]
> A `nektar-memory` receipt or signed `.zip` archive proves that a note was **saved, not altered afterward, and existed by its timestamp** — never that the note is objectively true in the real world. Nektar uses cryptographic selective disclosure, not ZK-SNARKs.

---

<details>
<summary><strong>Technical Architecture &amp; Protocol Details (For Developers &amp; Auditors)</strong></summary>

- **Zero-CGO Pure Go (`nektar-core`):** Shares storage (`modernc.org/sqlite` + FTS5), Git-DAG (`memrepo`), `CLKA v3` GGM `KeyRing`s, embedded `BRC-100` wallet custody, `BRC-104` 0-sat Sponsored Notarization with multi-hub failover + post-mining BUMP upgrade (`UpgradeHubProofBEEF`), and offline `.zip` archive verification with [`nektar`](https://github.com/kryptokrates/nektar) without code duplication.
- **Strictly lightweight:** Zero `mangle-go`, zero UI assets, zero LLM SDK imports inside the binary (enforced by `arch_test.go`).
- **Provenance & Secret Isolation:** `BRC-100` ECDSA signed `::PROGRESS` / `::BOUNDARY{}` provenance with monotonic `handoff_seq`, ciphertext-only `bsecret://` vaults + `borg` device halls (`256-bit RevocationSMTRoot`), RFC 6962 L80 `blogs`, and optional Glass Wall bridge (`-judge-url http://127.0.0.1:18420`) to the `nektar` Robot Judge.
- **Verify locally:**
  ```bash
  go vet ./...
  go test -race ./...
  go test -v -run TestArch .
  ```

</details>

Released under the [MIT License](LICENSE).

# nektar-memory

**One shared, drift-free Brain for your AI agents — reconstructable anytime into Markdown, plain `.txt`, or `llms.txt` (zero app lock-in).**

Works quietly behind **Claude Code, Cursor, Codex, Gemini**, zero-plugin **Obsidian**, and 24/7 assistants (**Hermes, OpenClaw**) so all your agents share one encrypted local memory — never isolated text files that drift or leak secrets.  
No cloud database. No account. No wallet required.

> **Want the full Shared Brain + Immune System in one installer?**  
> Start with **[`nektar`](https://github.com/kryptokrates/nektar)** (it includes `nektar-memory` automatically; creators can also opt into BSV Live Oracles & Community Pools later). Use this repo directly if you only want the lightweight memory engine.

<p align="center">
  <a href="https://nektar.run"><strong>nektar.run</strong></a> &middot;
  <a href="https://nektar.run/docs#brain"><strong>Memory Docs</strong></a> &middot;
  <a href="integrations/hermes/README.md"><strong>Hermes Plugin</strong></a> &middot;
  <a href="https://github.com/kryptokrates/nektar"><strong>nektar (Full Bundle)</strong></a> &middot;
  <a href="https://github.com/kryptokrates/nektar-core"><strong>nektar-core</strong></a>
</p>

---

## How It Works (In Plain English)

1. **Records work quietly:** When an agent reads files, edits code, and runs tests, `nektar-memory` captures a compact local log automatically in `<20 ms`.
2. **Only saves what actually worked:** A fix is only promoted to your shared library if **tests actually passed after the last edit**. Broken attempts are marked as dead-ends so the next agent doesn't waste time repeating them.
3. **Catches outdated notes before reuse:** Whenever an agent recalls an old memory, `nektar-memory` checks your real repo files in `<2 ms`. If the code changed or was deleted, the agent gets warned instead of misled.
4. **Safe sharing & 5-minute undo:** Changed your mind? Run `nektar-memory undo` within 5 minutes. Want to share a fix? `nektar-memory share` automatically strips API keys and keeps `> [!LOCK]` paragraphs private, exporting a single offline `.proof.html` card anyone can verify.

---

Something not working? See **[docs/GUIDE.md](https://github.com/kryptokrates/nektar/blob/master/docs/GUIDE.md)**.

## Start in 60 Seconds

```sh
# Build from source (Go 1.27+, no C compiler needed) or download a release binary
CGO_ENABLED=0 go build -o nektar-memory ./cmd/nektar-memory

# 1. Watch the 60-second two-agent demo & open the offline .proof.html card
nektar-memory demo -open

# 2. Auto-connect Claude Code, Cursor, Codex, Gemini & OpenBot
nektar-memory setup

# 3. Preview what is Shared vs. Private and export a .proof.html card
nektar-memory share -preview
nektar-memory share -open -copy
```

**Using Hermes Agent?** Install in one line:

```bash
hermes plugins install kryptokrates/nektar-hermes --enable
```

---

## Everyday Commands

Run bare `nektar-memory` for a live status overview, or `nektar-memory help --all` for advanced tools (`ingest` & `materialize` for `.md`/`.txt`/`llms.txt` or optional wikilink preset, Git sync, Secret Doors, ChatGPT/Claude imports).

| Command | What it does |
|---|---|
| `nektar-memory` | Shows live status (connected agents, today's verified fixes, active undo window). |
| `nektar-memory setup` | Connects Claude Code, Cursor, Codex, Gemini & OpenBot and starts the background service. |
| `nektar-memory demo` | Runs the 60-second two-agent demo (`-open` opens the offline `.proof.html` card). |
| `nektar-memory ask` | Searches your verified memories in ~10 ms (`-include-discarded` also shows failed dead-ends). |
| `nektar-memory remember` | Saves a private Markdown note manually. |
| `nektar-memory undo` | Cancels a recent auto-saved memory within 5 minutes (`-list` shows pending saves). |
| `nektar-memory share` | Shows a *Shared vs. Private* preview, strips secrets, and exports a `.proof.html` card (`-open`, `-copy`). |
| `nektar-memory adopt <file>` | Verifies a `.proof.html` or `.zip` offline and imports it safely for your agents. |
| `nektar-memory verify` | Audits your workspace for integrity & live code drift (`--strict` for CI), or verifies any `.proof.html`, PR `.md`, `.zip`, or `nektarr1.*` file offline. |
| `nektar-memory materialize <dir>` | Reconstructs read-only `.md`, `.txt`, `llms.txt`, or original files deterministically from fragments (`-format`, `-at <commit>`, `-unseal`). |

---

## Privacy & Honesty Promise

> [!IMPORTANT]
> - **Fragments first, universal views on demand:** Encrypted local fragments are the single source of truth (zero background file watchers, zero app lock-in). Reconstruct `.md`, `.txt`, `llms.txt`, or original files anytime via `materialize` (optional `-format obsidian` adds wikilinks + `_nektar/ACTIVE_RULES.md`). Three plain-English Access Zones keep data safe: **`Public`** (safe to share), **`Working Memory`** (private notes for your connected local agents), and **`Locked Vault`** (`> [!LOCK]` / `[LOCK]` secrets hidden from search, chat bots, and exports).
> - **What a Proof Card proves:** It proves that agent work and cited records were **saved, ran in order, and were not altered afterward** — never that an external statement is objectively true in the real world. Nektar uses cryptographic selective disclosure, not ZK-SNARKs.

---

<details>
<summary><strong>For Developers &amp; Auditors: Technical Architecture &amp; Tests</strong></summary>

- **Zero-CGO Pure Go (`nektar-core`):** Shares SQLite FTS5 storage, Git-DAG (`memrepo`), `CLKA v3` GGM encryption, embedded `BRC-100` wallet custody, 0-sat multi-hub timestamping (`overlay.nektar.run` → `overlay2.nektar.run`), and offline `.zip` verification with [`nektar`](https://github.com/kryptokrates/nektar).
- **Strictly lightweight:** Zero `mangle-go` and zero LLM SDK imports inside the binary (enforced by `arch_test.go`; includes lightweight embedded `ui_dist` local dashboard).
- **Release notes:** See [CHANGELOG.md](CHANGELOG.md).
- **Verify locally:**
  ```sh
  go vet ./...
  go test -race ./...
  go test -v -run TestArch .
  ```

</details>

Released under the [MIT License](LICENSE).

# nektar-memory

**Every important agent task automatically becomes a verifiable, reusable memory.**

`nektar-memory` works quietly behind **Claude Code, Cursor, Codex, OpenBot, Hermes, and Gemini**. Whenever an agent researches files, makes edits, and passes tests, Nektar captures a compact work log automatically (no manual *"please save"*), keeps secrets & `> [!LOCK]` paragraphs private on your device, and lets you share a **1-click Proof Card** anyone can verify offline without an account or wallet. See [CHANGELOG.md](CHANGELOG.md) for release notes.

> **Need hard AI safety rules, tool blockers, or spend caps?**
> Pair with **[`nektar`](https://github.com/kryptokrates/nektar)** — full docs at **[https://nektar.run/docs](https://nektar.run/docs)**.

<p align="center">
  <a href="https://nektar.run"><strong>nektar.run</strong></a> &middot;
  <a href="https://nektar.run/verify?sample=1"><strong>Live Proof Card</strong></a> &middot;
  <a href="https://nektar.run/docs#brain"><strong>Memory Docs</strong></a> &middot;
  <a href="integrations/hermes/README.md"><strong>Hermes Plugin</strong></a> &middot;
  <a href="https://github.com/kryptokrates/nektar"><strong>nektar (Safety Rules)</strong></a> &middot;
  <a href="https://github.com/kryptokrates/nektar-core"><strong>nektar-core</strong></a>
</p>

---

## 60-Second Quickstart (Zero Setup Friction)

```sh
# Build from source (Go 1.27+, zero CGO) or grab a release binary
CGO_ENABLED=0 go build -o nektar-memory ./cmd/nektar-memory

# 1. Experience the 60-second two-agent demo (Agent A solves -> Agent B reuses + Proof Card)
nektar-memory demo

# 2. Auto-connect Claude Code, Cursor, Codex & OpenBot + start silent background service
nektar-memory setup

# 3. Preview "What is shared vs. What stays private" & create a 1-click Proof Card
nektar-memory share -preview
nektar-memory share -out work.proof.html
```

**Using Hermes Agent?** Install in one line:

```bash
hermes plugins install kryptokrates/nektar-hermes --enable
```

---

## What Happens Automatically Behind the Scenes

- **Flight Recorder + Library (3 quality layers, zero self-poisoning):**
  1. **Layer 1 — Work Log (*Flight Recorder*):** Captures raw tool steps privately in `<20 ms`, never injected blindly into prompts.
  2. **Layer 2 — Working Summary (14-day TTL):** Tracks open progress and explicitly marks failed attempts as **`⚠ discarded` dead-ends** so agents never confuse a broken guess with a working fix.
  3. **Layer 3 — Verified Library Memory:** Only work that passes a quality gate (**tests passed**, **2+ independent sources**, or **user-confirmed/reused**) is promoted automatically (with a 5-minute undo grace window before background timestamping).
- **Two agents, one problem:** When a second agent (e.g. Cursor or Codex) starts on the same problem, Nektar injects the verified Library solution (including warnings about discarded dead-ends) at prompt start in ~10 ms.
- **Safe sharing preview (*Shared vs. Private*):** `nektar-memory share` blocks accidental sharing of unresolved failed drafts, automatically sweeps API keys/tokens into encrypted Secret Doors (`{{DOOR_NAME}}`), strips local home directory paths, and keeps `> [!LOCK]` paragraphs encrypted on your device.
- **Viral 1-click Proof Card & `adopt`:** Every `nektar-memory share` outputs a zero-upload `https://nektar.run/verify#archive=...` Proof Card (*Task · Result · Evidence · Executed · Status*) anyone can check in their browser without an account — or adopt straight into their own agent memory via `nektar-memory adopt "<link>"` (verified offline & quarantined under `memory/adopted/`).
- **Obsidian & local Markdown native:** Works directly on plain Markdown folders with `> [!LOCK]` paragraph encryption, 1-hop `[[wikilink]]` graphs, zero-LLM `brain consolidate`, and encrypted `nektar://` Git sync.

---

## Everyday Commands (8 Core Commands)

Run `nektar-memory help --all` for background daemon (`up`/`down`), Git-DAG (`repo`), Secret Doors (`doors`), Obsidian sync (`watch`), and ChatGPT/Claude archive imports.

| Command | Plain-English Purpose |
|---|---|
| `nektar-memory setup` | Auto-connect Claude Code, Cursor, Codex, OpenBot & other detected agents + start silent background service. |
| `nektar-memory demo` | Run the self-contained 60-second two-agent showcase (Flight Recorder -> Library -> Share -> Adopt). |
| `nektar-memory ask` | Search verified Library memories & `[[wikilinks]]` in ~10 ms (`-include-discarded` to inspect Flight Recorder dead-ends). |
| `nektar-memory remember` | Save a private Markdown note manually into a Space. |
| `nektar-memory share` | Preview *Shared vs. Private* (auto-scrubs secrets) and emit a 1-click browser Proof Card URL or `.proof.html`. |
| `nektar-memory adopt` | Verify a shared Proof Card link/file offline & adopt the solution safely into `memory/adopted/` for your agents. |
| `nektar-memory verify` | Verify any Proof Card (`.zip`), `.md` file with embedded receipts, or `nektarr1.*` token offline. |
| `nektar-memory status` | Check active Spaces and auto-captured agent work logs (add `wallet` only for optional self-funding details). |

---

## Honesty Rule

> [!IMPORTANT]
> A Nektar Proof Card or signed `.zip` archive proves that agent work and cited records were **saved, not altered afterward, and existed by their timestamp** — never that an external statement is objectively true in the real world. Nektar uses cryptographic selective disclosure, not ZK-SNARKs.

---

<details>
<summary><strong>Technical Architecture &amp; Protocol Details (For Developers &amp; Auditors)</strong></summary>

- **Zero-CGO Pure Go (`nektar-core`):** Shares SQLite FTS5 storage, Git-DAG (`memrepo`), `CLKA v3` GGM encryption, embedded `BRC-100` wallet custody, `BRC-104` 0-sat Sponsored Notarization with 2-hub failover (`overlay.nektar.run` → `overlay2.nektar.run`), and offline `.zip` verification with [`nektar`](https://github.com/kryptokrates/nektar).
- **Strictly lightweight:** Zero `mangle-go`, zero UI assets, zero LLM SDK imports inside the binary (enforced by `arch_test.go`).
- **Verify locally:**
  ```bash
  go vet ./...
  go test -race ./...
  go test -v -run TestArch .
  ```

</details>

Released under the [MIT License](LICENSE).

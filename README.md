# nektar-memory

**Universal Git-Versioned, Encrypted, Provable Markdown Memory, Offline MIT iLang Brain & Execution Traces** — built DRY on [`nektar-core`](../nektar-core) and designed to work standalone or across the Glass Wall alongside [`nektar`](../nektar) (v0.5.5 Robot Judge & Agent Safety Governor).

## Highlights

- **Markdown-First Git Versioning (`mdsync` + `memrepo`):** CommonMark AST heading-addressed section diffs, 3-way concurrent multi-agent merges, Git branches/tags/diffs, and portable `.zip` Open Memory Archives (`nektar-archive/v2`).
- **100% Offline MIT iLang + `Mem-Forever` Layout (`internal/ilang`):** Embeds the SHA-256-pinned MIT `ilang-spec` + `ilang-dict` canon directly into the Go binary (`//go:embed` — zero `mcp.ilang.ai` calls, zero Python runtime). Ships compact ~400-token `SessionBootPacket`s, `::PROGRESS` cross-model `HandoffReview` with verifiable `nektarr1.*` receipts, and deterministic `f_v5` evaluation (`M1..M8`).
- **2-State Privacy & `[!LOCK]` Vault Siphoning:** Notes default to **Private** (CLKA Level 25). Marking a block with `> [!LOCK]` (or `> [!ONLY-ME]`) atomically encrypts it at **Locked** (CLKA Level 80) and replaces it on disk with a tamper-evident `> [!LOCKED]` stub.
- **Zero-Hook `git-remote-nektar` (`nektar://`) & Cryptographic Doors (`internal/doors`, `internal/gitremote`):**
  - Native Git remote helper (`git push nektar main` / `git clone nektar://<space>`) that runs **even when `Mem-Forever` sets `core.hooksPath = engine/no-hooks`**.
  - Refuses plaintext `env/ledger.env` fail-closed on push and upgrades secrets via `nektar-memory doors import` into ciphertext-only `bsecret://` (`ses\x01`) + `borg` BRC-100 device halls (with 1-command lost-laptop revocation via 256-bit `RevocationSMTRoot`).
  - Streams `log/**` verbatim owner inputs into append-only L80 RFC 6962 `blogs` batches (`blb\x01` / `bla\x01`).
- **Fast Local FTS5 Recall & 6-Tool Universal MCP:** Connects via universal MCP (`remember`, `recall`, `groundedAnswer`, `verify`, `memory`, `ilang`) + `<150ms` fail-open hooks across Claude, Cursor, Codex, Hermes, Windsurf, and VS Code — coexisting cleanly under server key `"nektar-memory"` alongside `"nektar"`.
- **Optional Nektar Robot Judge Bridge (`judgebridge`):**
  - Syncs structured YAML frontmatter (`nektar_shard`, `nektar_facts`) and fenced ```` ```nektar-facts ```` blocks into `nektar` Law Books over BRC-104 mutual auth.
  - Tightens Robot Judge `PolicyDAG` evaluations deterministically via recomputed `f_v5` (`ilang_mode` — strictly tighten-only; `M1` can never weaken a Mangle rule or BRC-181 spend limit).
  - Optionally steps an L1 Rúnar `NektarAutomaton` covenant on accepted `handoff/CURRENT.md` transitions.
- **Headless API + Single Unified Console:** Runs as a hardened headless API & MCP daemon (`http://127.0.0.1:18422` Mainnet / `:18432` Testnet, protected by `<data-dir>/http-token` & Origin/CSRF guards). Browser visits to `:18422/` redirect directly into the **single unified Nektar Console** (`http://127.0.0.1:18420/brain`) served by `nektar` — zero duplicate UIs.

---

## Quickstart

```sh
# Build static zero-CGO binary and install git-remote-nektar helpers alongside it
CGO_ENABLED=0 go build -o nektar-memory ./cmd/nektar-memory
./nektar-memory remote-install

# Initialize or adopt a Mem-Forever / Markdown brain and start daemon (:18422)
nektar-memory brain init --dir ./my-brain --space my-brain
nektar-memory sync ./my-brain
nektar-memory up
```

### Using `git-remote-nektar` (`nektar://`)

```sh
# 1. Upgrade any legacy plaintext env/ledger.env into encrypted bsecret:// + borg doors
nektar-memory doors import -space my-brain -file env/ledger.env
nektar-memory doors list   -space my-brain

# 2. Push any Mem-Forever or plain Markdown Git repo (works even with core.hooksPath=no-hooks)
git remote add nektar nektar://my-brain
git push nektar main

# Optional: replicate encrypted capsules to a LightBSV Hub (zero-GitHub sync)
# git remote add nektar nektar://overlay.nektar.run/my-brain

# 3. Clone a shareable, secret-redacted copy onto another machine
git clone nektar://my-brain ./my-brain-clone
```

> [!WARNING]
> **Filtered Remote & Dual-Remote Expectation (`nektar://` vs. GitHub `origin`):**
> `git-remote-nektar` is an intentional **filtered cryptographic remote**, not a raw Git byte mirror. On push/clone it transforms `> [!LOCK]` blocks into `> [!LOCKED]` stubs, withholds Locked `L80` verbatim `log/**` files from shareable clones, and refuses plaintext `env/ledger.env` fail-closed.
> Because the filtered tree differs from an unredacted local repo, **commit SHAs cloned from `nektar://` will intentionally differ from a raw GitHub `origin`**.
> - **Safe dual-remote workflow:** Push from your primary working repo to `nektar` as a sovereign cryptographic vault/backup (or replace GitHub completely with `nektar://<hub>/<space>`).
> - **Avoid accidental history overwrite:** Do **not** merge or force-push a redacted `git clone nektar://...` checkout straight back into an unredacted GitHub `origin` branch unless you intentionally want `[!LOCKED]` stubs and stripped `log/**` on `origin`.

---

## Verification

```sh
go vet ./...
go test -count=1 ./...
go test -v -run TestArch .
```

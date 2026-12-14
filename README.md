# nektar-memory

**Universal Git-Versioned, Encrypted, Provable Markdown Memory Management & Execution Traces** — built DRY on [`nektar-core`](../nektar-core) and designed to work standalone or seamlessly alongside [`nektar`](../nektar) (Robot Judge & Agent Safety Governor).

## Highlights

- **Markdown-First Git Versioning (`mdsync` + `memrepo`):** CommonMark AST heading-addressed section diffs, 3-way concurrent multi-agent merges, Git branches/tags/diffs, and portable `.zip` Open Memory Archives (`nektar-archive/v2`).
- **2-State Privacy & `[!LOCK]` Vault Siphoning:** Notes default to **Private** (CLKA Level 25). Marking a block with `> [!LOCK]` (or `> [!ONLY-ME]`) atomically encrypts it at **Locked** (CLKA Level 80) and replaces it on disk with a tamper-evident `> [!LOCKED]` stub.
- **Fast Local FTS5 Recall:** Pure-Go SQLite FTS5 keyword ranking combined with verifiable decryption, branch/commit time-travel, Space pause/archive toggles, and zero-leakage isolation for Locked notes.
- **Universal Multi-Client Docking & Hooks:** Works with plain `.md` files in any editor or terminal, and connects via universal 5-tool MCP (`remember`, `recall`, `groundedAnswer`, `verify`, `memory`) + `<150ms` fail-open hooks to any compatible AI client without single-vendor lock-in — coexisting cleanly under server key `"nektar-memory"` alongside `"nektar"`.
- **Optional Nektar Robot Judge Bridge (`judgebridge`):**
  - Sync structured YAML frontmatter (`nektar_shard`, `nektar_facts`) and fenced ```` ```nektar-facts ```` blocks from Markdown into `nektar` Law Books over BRC-104 mutual auth.
  - Embed verifiable `nektarr1.*` / `nektarp1.*` receipt callouts inside `.md` documents and verify offline.
  - Optional fail-closed policy gating before unsealing `[!LOCKED]` blocks or exporting private archives.
- **Embedded 3-Tab Svelte 5 Console:** `Spaces & Markdown · Connected Apps & Activity · Verify & Judge Bridge` served at `http://127.0.0.1:18422` (`:18432` on `--testnet`).

## Quickstart

```sh
CGO_ENABLED=0 go build -o nektar-memory ./cmd/nektar-memory
nektar-memory sync .
nektar-memory up
```

## Verification

```sh
go vet ./...
go test -count=1 ./...
go test -v -run TestArch .
```

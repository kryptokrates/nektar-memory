---
name: nektar-memory
description: >
  Universal Git-versioned, encrypted, provable Markdown memory management and execution trace
  tracking built on nektar-core. Sync local .md files with AST section tracking and [!LOCK] vault
  siphoning, recall saved Space Notes via fast FTS5 + branch/time-travel search, ground factual
  answers with verifiable nektarr1.* receipts, export offline-verifiable .zip Open Memory Archives,
  and optionally bridge structured frontmatter facts and policy gates to nektar (Robot Judge).
---

# nektar-memory — Universal Verifiable Markdown Memory (`sync → remember → recall → verify`)

Single zero-CGO Go binary (`nektar-memory`, defaults to **Mainnet `:18422`** in `~/.nektar-memory/main`; pass `--testnet` for isolated **Testnet `:18432`** in `~/.nektar-memory/test`).
Works universally with plain Markdown (`.md`) files in any editor or terminal, and connects over standard MCP / hooks to any compatible AI coding or agent client without vendor lock-in.

## 1. Universal 5-Tool MCP Profile & 2-State Privacy

- **Core MCP tools:** `remember`, `recall`, `groundedAnswer`, `verify`, `memory`
- **2-state privacy:** Notes default to **`Private`** (`CLKA Level 25`, readable by authorized local tools). **`Locked`** (`CLKA Level 80`, `> [!LOCK]`) blocks are automatically siphoned off disk into encrypted vault storage, replaced by tamper-evident `> [!LOCKED]` stubs, and withheld unless the operator explicitly grants access.

## 2. Factual Memory & Markdown Workflow

1. **Recall first:** Call `recall {query, memory?, branch?, atCommit?}` before answering questions whose answers may live in project or personal Spaces.
2. **Ground factual answers:** Route factual summaries through `groundedAnswer` citing verified fragments (`cites: [{shard, seq}]`) or verbatim `quotes`. Only emit `receipt: nektarr1.<token>` when returned by `groundedAnswer`.
3. **Sync Markdown workspaces:** Use `nektar-memory sync .` / `watch .` to commit CommonMark heading-addressed section deltas into Git-versioned Spaces with 3-way concurrent merges and `[!LOCK]` vault siphoning.
4. **Verify independently:** Call `verify {token}` or `nektar-memory verify <archive.zip|file.md|token>` for 100% offline archive/SPV verification.
5. **Optional Nektar Robot Judge synergy:** When running alongside `nektar` (`:18420`), YAML frontmatter `nektar_facts` / fenced `nektar-facts` blocks can be synced to `nektar`'s Law Book (`nektar-memory judge sync-facts`), verifiable `nektarr1.*` / `nektarp1.*` receipts can be embedded in `.md` files, and high-sensitivity actions (unsealing `[!LOCKED]` stubs, unredacted exports) can be policy-gated by `nektar`.
6. **Local-First & Zero Second-Copy Drift:** Treat local workspace memory and the local `nektar-memory` store as authoritative (report remote-only deltas as a sync gap, never overwrite local state blindly). Never store file paths, function behavior, or live server state that `HEAD` holds directly; persist only irreducible reasoning (`why` chosen/rejected, boundaries), doors, and active handoff.
7. **Honest boundary:** Proofs establish **recorded + unaltered + existed by anchor time** — never that a note's contents are objectively true in the real world.

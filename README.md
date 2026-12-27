# nektar-memory

**The local encrypted Immutable Memory daemon behind [Nektar](https://github.com/kryptokrates/nektar).**

Gives Claude Code, Cursor, Codex, Devin, Antigravity, Gemini, Hermes, OpenClaw, and Obsidian one shared local memory — keeping your human documents and contracts strictly separated from AI notes, checking live files in `<2 ms` so stale advice is flagged automatically, and isolating `> [!LOCK]` secrets inside an encrypted **Vault** that AI prompts and exports never see.

> **Most users should install the full `nektar` CLI** (`curl -fsSL https://nektar.run/install.sh | sh`, then `nektar setup`), which bundles and auto-starts `nektar-memory` alongside **Policy Graph Rules**, the native Desktop Control Panel, recipient-addressed **`MemoryPacket`** transfers, and expiring **`KeyRing`** licenses. Use `nektar-memory` standalone only when you specifically want the headless 6-tool Memory MCP daemon (`127.0.0.1:18422`) by itself.

---

## Three Access Levels (`Context` · `Public` · `Vault`)

| Access Level | `zone` value | Who can read it | What belongs here |
|---|---|---|---|
| **Context** | `context` | Connected local AI agents + you | Everyday private AI context, bugfixes, and human-edited project decisions (default). |
| **Public** | `public` | Safe to share externally | Reusable **`MemoryPacket`** Delegated Graph Instances, PR proofs, and base Policy Graph bans. |
| **Vault** | `vault` | You only (separated tab) | `> [!LOCK]` passages and `bsecret://` Secret Doors — never shown in AI search, prompts, or exports. |

## Source Truth vs. AI Notes (`Primary` · `Verified` · `Unverified`)

Nektar never mixes your authoritative source documents with an AI agent's own thoughts or temporary traces:

| Epistemic Stratum | `stratum` filter | How it is created | Protection & lifecycle |
|---|---|---|---|
| **Primary** | `primary` | Written by you (CLI, Control Panel, Obsidian), imported via `ingest`, or **Pinned Rules** | **Immutable against AI agents** — agents cannot overwrite, delete, or path-shadow `Primary` fragments, and only `Primary` records can auto-sync executable **Rules**. |
| **Verified** | `verified` | AI fixes corroborated by live file hashes/tests, **Ruled-Out** (`::EXCLUDE`) dead-ends, or verified `MemoryPacket` imports | Kept active while cited code matches (`<2 ms` Contextual Drift check); foreign `MemoryPacket` imports cap at `Verified` (`Tainted=true`). |
| **Unverified** | `agent` | Uncorroborated AI working notes and hypotheses | Linked back to `Primary` records via `Refines` edges instead of replacing them; ages out of recall automatically after 14 days if unconfirmed. |

Execution logs (**Flight Recorder** traces) are stored in a domain-separated class and never enter memory recall or exports.

- **Fast Subgraphs vs. 100% Complete Audits:** Everyday hook and chat turns pull a compact `<1,800`-byte subgraph (`recall` `mode="focused"`, `<140 ms`). When an agent must review **every** contract or specification without skipping a single file, `recall(mode="exhaustive", stratum="primary")` + `groundedAnswer(sweepScope)` walks a snapshot-pinned inventory and issues a cryptographic **`SweepCoverageProof`** (`nektarr1.*`).

---

## Standalone Build & Quickstart (Zero CGO, Go 1.27+)

```sh
CGO_ENABLED=0 go build -o nektar-memory ./cmd/nektar-memory

# Connect detected local agents (Claude Code, Cursor, Codex, Devin, Antigravity, Gemini, Hermes, OpenClaw)
./nektar-memory setup

# Run the 60-second two-agent shared-memory demo
./nektar-memory demo
```

### Everyday Commands

```sh
# Import any folder or Obsidian vault as immutable Primary fragments & rebuild read-only views
nektar-memory ingest ~/Obsidian/MyVault
nektar-memory materialize ~/Obsidian/MyVault-View -format obsidian --read-only

# Search verified notes, hand off context between agents, or undo within 5 minutes
nektar-memory ask "how did we fix the webhook retry bug"
nektar-memory handoff --copy
nektar-memory undo -list

# Harvest accidentally pasted API keys into encrypted {{NAME}} Secret Doors
nektar-memory doors harvest -dir ~/Notes/MyProject
nektar-memory brain consolidate -dir ~/Notes/MyProject
```

---

## 6-Tool Memory MCP Surface (`nektar-memory mcp` / `127.0.0.1:18422/mcp`)

| Tool | Purpose |
|---|---|
| `remember` | Save, supersede, or rule out (`exclude=true`) encrypted Memory Fragments (`zone`: `context` \| `public` \| `vault`; `refines` links AI notes to `Primary` truth; `> [!LOCK]` auto-routes to `Vault`). |
| `recall` | Focused `<5 ms` subgraph search (`mode="focused"`) **or** 100%-complete snapshot-pinned pagination (`mode="exhaustive"` / `read_exhaustive`) filtered by `stratum` (`primary` \| `verified` \| `agent`) with `<2 ms` live Contextual Drift checks. |
| `groundedAnswer` | Verify verbatim citations (`space#seq`) — and optional `sweepScope` 100%-coverage witnesses (`SweepCoverageProof`) — and emit a standalone `nektarr1.*` Reconstructive Certificate. |
| `spaces` | Manage Git-versioned Spaces, branches, diffs, 3-way merges, `Refines` lineage graphs, sessions, `ingest`, and `materialize`. |
| `hygiene` | Workspace Contextual Drift summary, 5-minute `undo`, `confirm`/`refute`/`forget` (fail-closed on `Primary` for AI callers), offline `consolidate`, and secret-free `doors`/`audit` inspection. |
| `handoff` | Preview and export secret-scrubbed **`MemoryPacket`** Delegated Graph Instances (`share` / `adopt`), PR work proofs, session boot packets, and scoped **Clearance KeyRings**. |

<details>
<summary><strong>Technical details: storage, epistemic spine &amp; security invariants</strong></summary>

- **Fragment-centric storage (`arXiv:2506.13246v1`):** Immutable, hash-addressed fragments (`space#seq`, `HDP` binding ECDSA-signed `Provenance.Modality`, Access Level, Domain, Epoch, `Refines` DAG edges) in pure-Go SQLite WAL (`nektar-core/store`) are the sole source of truth. Dual-Class `RecordClassTrace` (`0x02` leaves) keeps execution traces strictly disjoint from `RecordClassFragment`.
- **Single canonical epistemic classifier (`nektar-core/epistemic`):** `epistemic.Resolve` governs write-time signing, query-time filtering, `Primary` immutability & path-shadowing protection (`enforcePrimaryPathShadowGuard`), `Tainted=true` ceiling on adopted `MemoryPacket`s, and `Primary`-only **Rules** auto-sync.
- **Exhaustive completeness proofs (`SweepCoverageProof`):** `RecallExhaustive` pins `SetDigest = SHA256("nektar:sweep-set:v1\x00" || space || "\x00" || stratum || ...)` over `(seq, HDP)` pairs, supports byte-budgeted `cursor`s and disjoint `"k/K"` subagent `partition`s, and seals HDP read-witnesses into `nektarr1.*` CBOR Key `29` verified by `VerifySweepCoverage`.
- **Loopback hardening:** Binds strictly to `127.0.0.1:18422` (`:18432` on `--testnet`), rejects non-loopback `Host` headers (`403` DNS-rebinding guard), enforces `-require-judge-gate` when paired with `nektar`, and keeps raw private keys inside `nektar-core` custody packages (`arch_test.go`).
- **Build & verification:** `CGO_ENABLED=0 go vet ./... && CGO_ENABLED=0 go test ./...` (set `NEKTAR_NO_MEMORY=1` in isolated Windows daemon tests).

</details>

---

## License

MIT

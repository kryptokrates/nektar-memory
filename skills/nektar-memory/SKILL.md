---
name: nektar-memory
description: >
  Private, encrypted Markdown memory and deterministic Rules for your agent. Runs automatically in
  the background via hooks, keeps human Primary source truth strictly separated from AI notes,
  locks sensitive passages in [!LOCK], and exposes the unified 9-tool Nektar MCP surface
  (`recall`, `remember`, `groundedAnswer`, `spaces`, `hygiene`, `handoff`, `rules`, `adjudicate`, `verify`).
---

# nektar-memory — Shared Memory, Epistemic Strata & Rules

Focused memory recall, pre-tool Rules checks, and `> [!LOCK]` Vault secret isolation run automatically in the background each turn. Only call MCP tools explicitly when searching deeper context, auditing 100% of `Primary` documents, saving durable findings, handing off work, or checking Rules and proofs.

## Source Truth vs. AI Notes (`Primary` · `Verified` · `Unverified`)

- **`Primary` (`stratum="primary"`):** Human-authored notes, ingested files/contracts, and Pinned Rules. **Immutable against AI agents** — never pass `supersedes` or `forget` against a `Primary` fragment. Attach your own analysis or synthesis with `remember(..., refines=[{targetSeq: <seq>, kind: "derived_from"}])`.
- **`Verified` (`stratum="verified"`):** Code/test-corroborated fixes, Ruled-Out (`exclude=true`) dead-ends, and adopted `MemoryPacket`s.
- **`Unverified` (`stratum="agent"`):** Working AI notes and hypotheses (auto-retired after 14 days if unconfirmed).

## Unified 9-Tool Nektar MCP Surface

- **Fast focused search (default):** `recall(query="<keywords>", space="<optional-space>", stratum="<optional: primary|verified|agent>")`
- **100%-complete document audit (zero omissions across N contracts/files):**
  1. Page through `recall(space="<space>", stratum="primary", mode="exhaustive", cursor="")` (optional `query` pre-filters matches while returning `unmatchedRefs`; pass `partition="1/4"`..`"4/4"` to fan out across subagents) until `nextCursor` is empty.
  2. Read any needed `unmatchedRefs` via `recall(space="<space>", mode="read_exhaustive", seqs=[...])` so every fragment's `HDP` witness is recorded.
  3. Seal completeness with `groundedAnswer(claims=[...], sweepScope={space: "<space>", stratum: "primary", setDigest: "<setDigest>"})` to obtain a `nektarr1.*` proof carrying a cryptographic `SweepCoverageProof`.
- **Save, refine, or rule out a fragment:** `remember(text="<markdown>", space="<space>", zone="context", refines=[...])` (`zone`: `context` | `public` | `vault`; wrap secrets in `> [!LOCK]`; set `exclude=true` to record a Ruled-Out dead-end)
- **Cite & prove answers:** `groundedAnswer(claims=[{text: "...", citations: [{space: "...", seq: 1}]}])`
- **Spaces, Git branches, diffs & folder sync:** `spaces(action="list|read|log|branches|diff|graph|ingest|materialize", space="<space>")`
- **Drift checks, 5-min undo & secret-free Vault handles:** `hygiene(action="summary|verify_workspace|undo|list_undo|confirm|refute|forget|doors")`
- **Share `MemoryPacket`s, `KeyRing`s & PR proofs:** `handoff(action="share|share_preview|adopt|boot_packet|issue_keyring", space="<space>")`
- **Inspect or draft deterministic Rules:** `rules(action="list|state|rule_schema|draft_rule|add_facts|add_rules|export_json", space="<space>")`
- **Check a formal Rule verdict (`PROVEN` | `DENIED` | `UNPROVABLE`):** `adjudicate(space="<space>", queryAtom="...")`
- **Verify `nektarr1.*` tokens, `.receipt.json` bundles, or JSON Rules offline:** `verify(token="nektarr1....")`

## Plain-English Transparency

- Use plain everyday terms (`Context`, `Public`, `Vault` for Access Levels; `Primary`, `Verified`, `Unverified` for Epistemic Strata); never expose internal wire numbers or raw Datalog jargon unless asked.
- Proofs establish that records and completeness sweeps were recorded, unaltered, and derived from the locked archive — never objective truth of external real-world claims.

---
name: nektar-memory
description: >
  Encrypted, Git-versioned Markdown brain protocol backed by nektar-memory. Syncs local Markdown
  files with CommonMark AST section tracking and [!LOCK] CLKA L80 vault siphoning, recalls notes
  via fast local SQLite FTS5, validates offline MIT iLang v5.0 brain layouts, and stamps signed
  nektarr1.* receipts with optional BSV anchoring and nektar Robot Judge interoperability.
---

# nektar-memory — Verifiable Encrypted Markdown Brain Protocol

1. **Brain layout:** `BRAIN.md` (entry), `handoff/CURRENT.md` (session hand-off + `::PROGRESS` line), `soul/soul.md` & `soul/agent.md`, `memory/MEMORY.md` (compact topic index, one file per durable memory under `memory/`), and `log/YYYY-MM-DD.md` (verbatim owner log encrypted at CLKA Level 80).
2. **2-State privacy (`[!LOCK]`):** Normal Markdown notes are stored encrypted at **Private** (CLKA Level 25). Wrap any secret or owner-only passage in a `> [!LOCK]` callout — on sync, `nektar-memory` atomically encrypts it at **Locked** (CLKA Level 80) and replaces the plaintext on disk with a tamper-evident `> [!LOCKED]` stub. Never write plaintext API keys into `env/ledger.env`; upgrade secrets via `nektar-memory doors import`.
3. **Use `nektar_memory` cleanly:**
   - Edit brain Markdown files with standard file tools, then call `nektar_memory(action="sync")` at milestones to commit section diffs and siphon any `> [!LOCK]` blocks.
   - Call `nektar_memory(action="recall", query="...")` to search across encrypted Spaces via local FTS5 or time-travel by commit/tag.
   - Call `nektar_memory(action="handoff", path="handoff/CURRENT.md")` to review and stamp a signed `nektarr1.*` receipt before hand-off.
   - Call `nektar_memory(action="verify", token="nektarr1....")` to verify any receipt or Markdown file offline.
   - Call `nektar_memory(action="ilang", ilang_action="validate|lookup|fv5", ...)` for 100% offline MIT iLang v5.0 tooling.
4. **Local-First & Zero Second-Copy Drift:** Local brain files on this machine and the local `nektar-memory` store are authoritative; treat remote-only deltas as a sync gap to report, never a reason to overwrite local state. Never copy code file paths, function behavior, or live server state that `HEAD` holds directly — store only irreducible reasoning (`why` chosen/rejected, boundaries), doors, and active hand-off.
5. **Honest epistemic boundary:** Receipts prove a note or hand-off was **recorded, unaltered, and existed by anchor time** — never that a claim is objectively true in the real world. Never fabricate a `nektarr1.*` receipt footer.

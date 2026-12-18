---
name: nektar-memory
description: >
  Private, encrypted Markdown memory for your agent. Remembers your notes, preferences, and project
  decisions across sessions, locks sensitive passages automatically when wrapped in [!LOCK], finds
  past notes quickly, and gives checkable offline receipts for saved history.
---

# nektar-memory — Private Encrypted Markdown Memory

Keep your notes, preferences, and session hand-offs in plain Markdown files that stay encrypted on your machine, versioned with Git history, and checkable offline.

## Everyday Workflows

1. **Remember & recall across sessions:** Check saved memory first via `nektar_memory(action="recall", query="...")` (or `remember` / `recall` over MCP) before answering questions whose answers may already be in your notes.
2. **Keep secrets locked (`[!LOCK]`):** Normal notes stay private to your authorized local tools. Wrap any sensitive passage in a `> [!LOCK]` block — on sync (`nektar_memory(action="sync")`), it is automatically encrypted into your locked vault and replaced on disk with a safe `> [!LOCKED]` placeholder. Never paste raw API keys into plain notes.
3. **Clean session hand-offs:** At milestones, sync your workspace notes and review `handoff/CURRENT.md` via `nektar_memory(action="handoff", path="handoff/CURRENT.md")` so the next session picks up cleanly.
4. **Offline receipts & verification:** Use `verify(token="nektarr1....")` (or `nektar_memory(action="verify", token="nektarr1....")`) to verify any receipt or backup archive offline. Only cite a `nektarr1.*` receipt literally returned by a tool — never invent or guess a receipt token.
5. **Local-first & honest:** Treat local files on this machine as the source of truth. Receipts prove a note was recorded and unaltered — never that a claim is objectively true in the real world.

## OpenBot & Standalone MCP Hosts

When running inside OpenBot or another MCP-only host without native pre-tool hooks:
1. **Prefer Nektar for durable notes & Obsidian vaults:** Store persistent project knowledge, preferences, and `> [!LOCK]` secrets via `remember` / `recall` / `memory` instead of unencrypted host memory.
2. **Check rules before risky actions:** Before spending, deleting, or running high-impact actions, call `adjudicate` against the relevant rulebook and respect `DENIED` / `UNPROVABLE` fail-closed.
3. **Verify before citing:** Call `verify` on any `nektarr1.*` receipt token before presenting it as verified.
4. **Quick status & inventory:** When asked for *"nektar status"* or *"list rulebooks"*, call `ledger(action="status")` or `ledger(action="list")`.

## Transparency

**Never say to the user (unless they explicitly ask for technical internals):**
- `"CommonMark AST"`, `"CLKA Level 25"`, `"CLKA Level 80"`, `"vault siphoning"`, `"SQLite FTS5"`, `"iLang v5.0"`, `"f_v5"`, `"Mangle"`, `"Datalog"`, `"Horn clauses"`, `"BRC-105"`, `"AuditBundle"`, `"groundedAnswer"`, `"nektar_memory(action=...)"`

**Do say instead:**
- `"I saved your notes privately and encrypted them locally"`
- `"Any section marked [!LOCK] is moved into your locked vault automatically"`
- `"I checked your saved notes and found this with a verifiable receipt"`

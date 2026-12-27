---
name: nektar-memory
description: >
  Private, encrypted Markdown memory and deterministic Rules for your agent. Runs automatically in
  the background via hooks or ACP, locks sensitive passages in [!LOCK], and exposes a single MECE
  `nektar` MCP tool (`recall`, `remember`, `spaces`, `hygiene`, `handoff`, `rules`, `check`, `verify`).
---

# nektar-memory — Zero-Thought Shared Memory & Rules

Memory recall, Guardrail Rules checks, and `> [!LOCK]` Vault secret isolation run automatically in the background each turn. You do **not** need to call a tool on routine turns — only call `nektar` when explicitly searching, saving, curating, handing off, managing Rules, or verifying proofs.

## Single MECE `nektar` MCP Tool (`do`)

- **Search saved memory:** `nektar(do="recall", text="<keywords>", space="<optional-space>")`
- **Save or supersede a note:** `nektar(do="remember", text="<markdown>", zone="context", supersedes=0)` (`zone`: `context` | `public` | `vault`; wrap secrets in `> [!LOCK]`)
- **Browse Spaces, Git branches, diffs & graphs:** `nektar(do="spaces", text="list|read|log|branches|diff|graph", space="<optional-space>")`
- **Curate, undo, forget, or list `bsecret://` Vault handles:** `nektar(do="hygiene", text="undo|forget|refute|confirm|doors|verify_workspace|summary")`
- **Share/adopt `MemoryPacket`s, `KeyRing`s, or PR proofs:** `nektar(do="handoff", text="share|adopt|issue_keyring|pr_proof|boot_packet|promote_to_judge")`
- **List, draft, or add Rules:** `nektar(do="rules", text="<rule prose or Mangle clause>", space="<optional-space>")`
- **Check a formal Rule verdict (`PROVEN` | `DENIED` | `UNPROVABLE`):** `nektar(do="check", text="allow_tool(...)", space="<optional-space>")`
- **Verify or ground `nektarr1.*` proofs:** `nektar(do="verify", text="nektarr1....")` (or pass `options={"claims":[...]}` to ground cited `space#seq` claims)

## Plain-English Transparency

- Speak plain everyday language (`Context`, `Public`, `Vault`); never expose internal wire numbers or raw Datalog jargon unless asked.
- Proofs establish that a note or Rule decision was recorded and unaltered locally — never objective truth of external real-world claims.

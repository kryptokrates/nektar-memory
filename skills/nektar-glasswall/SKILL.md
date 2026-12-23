---
name: nektar-glasswall
description: >
  Bridge iLang v5.0 MODULE::MEMORY and Mem-Forever Markdown brains across the
  Nektar Glass Wall (RFC-007): 100% offline MIT iLang tools, CLKA v3 encrypted
  Git sync via git-remote-nektar (nektar://), bsecret+borg cryptographic doors,
  Locked Vault audit streams, Cryptographic Selective Forgetting, and tighten-only
  Nektar Immune System enforcement.
---

# Nektar Glass Wall Skill (`RFC-007` — `ilang` × `nektar-memory` × `nektar`)

Use this skill when operating an AI agent (Claude Code, Cursor, Codex, Gemini, Hermes, OpenClaw) that combines **iLang v5.0 / `Mem-Forever`** working memory *outside* the Glass Wall with **Nektar** cryptographic proofs and deterministic Immune System rules *inside* the Glass Wall.

## 1. Zero-Central-Dependency Rule
- **Never** call `https://mcp.ilang.ai/mcp` or external LLM scoring APIs (`TYPESAFE_API_KEY`).
- Always load the SHA-256-pinned MIT iLang runtime, validator, dictionary, SOUL, Source Book, and `f_v5` locally via `nektar-memory`'s opt-in `ilang` MCP tool (`NEKTAR_MCP_ENABLE_ILANG=1`, `action: runtime | full | validate | lookup | soul | source_book | fv5 | confirm_exclude`) and session handoff flows via `handoff` (`action: boot_packet | paste_packet | handoff_review`).

## 2. iLang `MODULE::MEMORY` → Nektar Mapping

| iLang Operation | Tool / Command | Effect |
|---|---|---|
| `[BOOT:@BRAIN]` | `handoff {action: "boot_packet", space: "..."}` | Loads the compact ~400-token `BRAIN.md` + `handoff/CURRENT.md` (`::PROGRESS`) + `soul/` + `memory/MEMORY.md` boot context (with **Locked Vault** secrets withheld). |
| `[PASTE:@BRAIN]` | `handoff {action: "paste_packet", space: "..."}` or `nektar-memory brain paste` | Builds the ~800-token single-message bundle (`GRAMMAR-CARD` + `handoff` blocks + secret-free Secret Doors summary + `{{UNHARVESTED ...}}` masking) for zero-tool web chats; merge fenced replies via `nektar-memory brain handoff -overlay`. |
| `[WRIT:@MEMORY\|zone=working_memory] => [SEAL:@NEKTAR]` | `remember` or `git push nektar main` (`nektar://<space>`) | Encrypts in **Working Memory** (`> [!LOCK]` auto-siphoned to **Locked Vault**), writes `memrepo` Git DAG commit, queues 20s `NektarAnchor` / 0-sat Sponsored Notarization. |
| `[READ:@MEMORY\|asOf=block] => [PROVE:@NEKTAR]` | `recall` → `groundedAnswer` | Recalls via SQLite FTS5 + verifiable decryption and emits a signed `nektarr1.*` receipt footer. |
| `[HANDOFF:@CURRENT]` | `handoff {action: "handoff_review", space: "...", text: "..."}` | Compares candidate `handoff/CURRENT.md` block-by-block against HEAD (blocks dropped `unverified` items as `for_owner`), commits `TransitionRecord`, and stamps a checkable `nektarr1.*` receipt. |
| `[CONFIRM:@EXCLUDE]` | `ilang {action: "confirm_exclude", space: "...", query: "<id>"}` | Promotes `::EXCLUDE{<id>|...|left:<val>}` into a BRC-100-owner-signed `::FACT{key:<id>|...|by:owner_confirmed}` while preserving the `::EXCLUDE` line as the elimination trail. |
| `[PRUNE:@MEMORY]` (*Selective Forgetting*) | `hygiene {action: "forget", space: "...", seq: N}` | Shreds plaintext & FTS5 tokens, rotates CLKA epoch, updates 256-bit revocation state while preserving anchored historical ciphertext hashes. |
| `[VERI:@RECEIPT]` | `verify {token: "nektarr1...."}` | Runs offline verification of a receipt token, `.receipt.json` `AuditBundle`, or `.zip` archive. |
| `[DOORS:@SECRETS]` | `nektar-memory doors import\|list\|unlock\|revoke-device` | Upgrades `env/ledger.env` into `bsecret://` (`ses\x01`) + `borg` BRC-100 machine halls; plaintext `env/ledger.env` is refused fail-closed on `git push nektar main`. |

## 3. Local-First (`v3.4`), Zero Second-Copy Drift & Filtered Remote Rules
- **Local-First (`v3.4`):** Local files on disk and the local `nektar-memory` store are authoritative; read remotes second only to cross-check, and report remote-only deltas as a sync gap rather than blindly overwriting local state.
- **Zero Second-Copy Drift ($M \cap \operatorname{live}(S) = \varnothing$):** Never store file paths, function behavior, or live server state that `HEAD` or a live tool can read directly; persist only irreducible reasoning (`why` chosen/rejected, boundaries), doors, and active handoff.
- **Filtered Remote (`nektar://` vs. `origin`):** `git-remote-nektar` (`nektar://`) intentionally converts `> [!LOCK]` into redacted `> [!LOCKED]` placeholder stubs and withholds **Locked Vault** `log/**` on clone, so commit SHAs from `git clone nektar://<space>` differ from an unredacted GitHub `origin`. Never merge or force-push a redacted `nektar://` clone back onto an unredacted `origin` branch unless explicitly requested.

## 4. Tighten-Only Safety Boundary (`nektar` Immune System)
- High-stakes actions (shell execution, credential paths, API calls) cross into **`nektar`** (`adjudicate`, `nektar gate`, `nektar protect`).
- `::JUDGE{v5.0}` vectors are deterministically recomputed via `f_v5(V)` in pure Go; restrictive modes (`M5`/`M6`/`M7`/`M8`) may **only tighten** (block or trigger operator approval), while `M1` can **never** bypass a Mangle rule or base `Public`-zone prohibition.
- Never fabricate a `nektarr1.*` receipt token or omit `UNPROVABLE` epistemic silence.

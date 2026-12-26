# nektar-memory — Immutable Memory Daemon Checklist

**North Star (`../nektar/docs/specs/00-product-thesis.md`):** Fragment-first encrypted local Immutable Memory, `[!LOCK]` Vault secret isolation, `<2 ms` Contextual Drift verification, lossless Markdown/Obsidian projection, and offline signed `MemoryPacket` Delegated Graph Instances & `.receipt.json` Reconstructive Certificates (`cmd/nektar-memory`, default `127.0.0.1:18422`, pure Go 1.27, `CGO_ENABLED=0`).

## 1. Memory & Security Invariants (`arch_test.go`)

- **Fragment-first truth:** Encrypted SQLite/Git-DAG fragments (`nektar-core/{store,memrepo}`) are the sole source of truth. External folders and Obsidian vaults are reconstructable projections (`ingest` / `materialize`) requiring zero third-party plugins.
- **Vault `[!LOCK]` siphoning:** Every `> [!LOCK]`, `<!-- nektar:lock -->`, or `[LOCK]...[/LOCK]` span MUST be siphoned into a **Vault** Access Level fragment (wire tier `80`) and replaced with a `{{NEKTAR_LOCK:...}}` / redacted placeholder before resting in **Context** (wire tier `25`) or **Public** fragments (`0`), entering FTS5, or leaving the machine in shared exports.
- **5-layer DAG & 3-repo DRY boundary (`TestArchLayerBoundaries`, `TestArchDRYAndPurityBoundaries`):**
  - `L0`: `ilang`, `memindex`, `extract`, `importer`, `judgebridge` (`ilang` is 100% offline — zero `net/http`)
  - `L1`: `dock`, `doors`, `materialize`, `ingest`, `hooks` · `L2`: `service` · `L3`: `server`, `gitremote` · `L4`: `e2e`
  - **Never** import `mangle-go`, `nektar`, or raw `ec`/`dsecp` private-key constructors; talk to `nektar` (`:18420`) strictly over `internal/judgebridge`.
- **Loopback HTTP hardening (`:18422`):** Enforce loopback `Host` header validation (`403` on DNS rebinding), loopback-gated CORS, and outer `http.MaxBytesReader` caps.
- **File-size ratchet:** New production `.go` files `<= 800` LOC (hard ceiling `< 1200` LOC).

## 2. Verification & CI Hygiene

- **Standalone CI parity:** Always run `GOWORK=off go test -race ./...` and `golangci-lint run --new-from-rev=origin/master ./...` against the tagged `nektar-core` version in `go.mod`.
- **Honesty rule:** Never fabricate `nektarr1.*` tokens; receipts prove memory steps were *recorded and unaltered*, never external real-world truth.
- **GitHub Push Protection (`GH013`):** Construct synthetic test secret tokens dynamically (`"sk-" + "proj-..."`) — never write literal secret prefixes in test files.

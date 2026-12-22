# Hermes Agent Integration (Moved to `nektar-hermes`)

The legacy standalone `nektar-memory` Hermes plugin previously hosted in this folder has been consolidated into the single official unified plugin repository:

- **Repository:** [https://github.com/kryptokrates/nektar-hermes](https://github.com/kryptokrates/nektar-hermes)

## Quick Setup

```bash
hermes plugins install kryptokrates/nektar-hermes --enable
```

Then inside Hermes, run `/nektar connect` to connect your local `nektar-memory` (`http://127.0.0.1:18422/mcp`) alongside the Nektar Immune System (`:18420`) with unified verification, branch-isolated Git-DAG memory (`branches`, `read`, `diff`, `merge`, `tag`, `promote_to_judge`), and zero duplicate tools.

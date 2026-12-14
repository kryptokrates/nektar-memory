This directory is intentionally empty.

Every `git` subprocess started by the `nektar-memory` Hermes MemoryProvider plugin
passes `-c core.hooksPath=<this-dir>` so untrusted repository hooks inside a cloned
brain directory can never execute automatically.

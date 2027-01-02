---
kind: reference
watches: sentinela-core/src/deploy_path.rs
checked: 2026-12-31
seal: f234e232e8dc
---

# Deploy source: the flake (default), the gate's store path, or an armed one

`deploy_source:` (`sentinela-config::DeploySourceConfig`, tagged `kind:`).

| `kind` | Which revision | Which system | When the system is not there |
|---|---|---|---|
| `flake` (default) | the head of the branch | evaluates `<flake_url>/<rev>#<hostname>` | builds it |
| `store_path` | the head of the branch | this node's entry in the git note on `<rev>` under `manifest_ref` | falls back to `flake` for that tick and logs why |
| `armed` | the one the file names | the path the file names | does nothing: the tick is deferred, never the flake |

**`store_path`.** The note (default `refs/notes/promoted-paths`) is written by
the nix repo's promotion gate when it releases `<rev>`. The path is realised
through the daemon (`nix-store --realise`, `NIX_REMOTE=daemon`), the system
profile is set to it, and it is activated (`real_env::path_switch_steps`). A
missing note, a note for another revision, no entry for this node, a path that
is not a store path (or, on NixOS, not `nixos-system-<hostname>-…`) or a path
that does not realise falls back to the flake.

**`armed`.** `file` is written by another agent on the node when a system is
whole in the store and may be switched to: the store path on the first line,
the revision it was built from on the second. That agent decides what and
when, and takes the file away when the answer is no longer yes; sentinela
keeps the lock, the switch, probation and the rollback. No file means nothing
is asked for: the last activated revision counts as the head. An unreadable
file is a probe error. The node evaluates nothing. `inert_paths` does
not apply: the agent that armed a system waits to see it run.

Probation and rollback are the same for all three: they work on generations. A
revision that was rolled back stays refused by its revision.

Code: `real_env::deploy_target`, `sentinela-core/src/deploy_path.rs`.

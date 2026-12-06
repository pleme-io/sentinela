# Deploy source: the flake (default) or the gate's store path

`deploy_source:` (`sentinela-config::DeploySourceConfig`, tagged `kind:`).
`flake` evaluates `<flake_url>/<rev>#<hostname>`, unchanged. `store_path`
reads the git note on `<rev>` under `manifest_ref` (default
`refs/notes/promoted-paths`, written by the nix repo's promotion gate when it
releases `<rev>`), takes this node's entry, realises it through the daemon
(`nix-store --realise`, `NIX_REMOTE=daemon`), then sets the system profile to
it and activates it (`real_env::path_switch_steps`). A missing note, a note
for another revision, no entry for this node, a path that is not a store path
(or, on NixOS, not `nixos-system-<hostname>-…`) or a path that does not
realise falls back to the flake for that tick and logs why
(`real_env::deploy_target`, `sentinela-core/src/deploy_path.rs`). Probation and
rollback are unchanged: both work on generations.

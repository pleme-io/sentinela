# Rollback on NixOS

Up: [CLAUDE.md](../CLAUDE.md)

On NixOS the rollback's `switch-to-configuration` runs with `NIXOS_NO_CHECK=1`
(a pre-switch gate that holds forward moves, like plo's engenho restart gate,
must not hold the switch that undoes one), and "which generation" means the one
whose closure RUNS (`/run/current-system`), not the one the profile names: a
rollback flips the profile before it activates, so a failed activation must not
read as rolled back. `rollback_to` returns Ok only once the restored generation
is running (`real_env::rollback_steps`, `real_env::running_generation`).

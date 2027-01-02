---
kind: explanation
watches: sentinela/src/real_env.rs#rollback_steps, sentinela/src/real_env.rs#running_generation, sentinela-core/src/switch_units.rs#only_ignored_units_failed
checked: 2027-01-02
seal: 795636ec127c
---

# Rollback on NixOS

Up: [CLAUDE.md](../CLAUDE.md)

On NixOS the rollback's `switch-to-configuration` runs with `NIXOS_NO_CHECK=1`
(a pre-switch gate that holds forward moves, like plo's engenho restart gate,
must not hold the switch that undoes one), and "which generation" means the one
whose closure RUNS (`/run/current-system`), not the one the profile names: a
rollback flips the profile before it activates, so a failed activation must not
read as rolled back. `rollback_to` returns Ok only once the restored generation
is running (`real_env::rollback_steps`, `real_env::running_generation`).

## A failed unit that does not count

`switch-to-configuration` exits 4 while any unit of the machine is failed or
waits for its next retry, also one the switch never touched. On plo, 2027-01-01,
a bad internet connection made daily downloads retry, and each deploy read as
failed. `switch_ignores_units` names such units in full. A switch has worked when
all it complains about is them (`sentinela_core::only_ignored_units_failed`);
any other failed unit, a failed activation script or output that does not show
the whole switch fails it as before. Empty, the default, ignores nothing.

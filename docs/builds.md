---
kind: reference
watches: sentinela/src/turns.rs, sentinela/src/left_build.rs
checked: 2027-01-01
seal: 07fba00295e1
---

# Builds: the lock, and a build left behind

Up: [CLAUDE.md](../CLAUDE.md)

## The build lock goes to the one that waited longest

`hold` and `hand-switch` wait in one line beside the lock (`<path>.line`,
`sentinela/src/turns.rs`): a place is a locked file, so one whose waiter died is
passed over. `build_lock.in_order: false` is off: whoever asks first. The loop
keeps its place from tick to tick and leaves it when it has nothing to build.

## More than one at once

`build_lock.seats` (default 1) is how many `hold` commands may run at once. Seat
1 is the lock; seat n is `<path>.<n>`. With another one running, a `hold` starts
only when `beside_need_mib` (12288) is free and the last one started
`beside_after_seconds` (300) ago. The loop's own build and a hand switch hold
the lock alone: they wait until every seat is empty, and nobody behind them in
the line starts first.

`hold --need-mib N` says the most memory the command takes; without it
`beside_need_mib` counts. The promises of all that run stay within
`build_lock.budget_mib` (0 counts nothing). Free memory at the start is not
enough: on rio, 2026-12-31, four started with 12 GiB free each time, one test
then grew to 9 GB, and earlyoom stopped five compilers.

## A small and short one need not wait

`hold --at-most SECONDS` bounds any command: it is stopped when they are over
(exit 124). With `build_lock.short.max_need_mib` above 0, one that needs no more
than that and ends within `short.max_seconds` (900) starts beside the others,
outside line and budget, when its need plus `short.reserve_mib` (6144) is free.
It is stopped (exit 75) when less than `short.stop_below_mib` (4096) is free.
One at a time, and never beside the loop's own build or a hand switch: when the
last seat empties for them, no new one starts. Receipt: on rio, 2027-01-01, a
four-minute image build waited over an hour behind two landings.

It also passes an update at the front that waits for `build_memory.need_mib`
while nothing runs. Receipt: on rio, 2027-01-02, one that lacked 400 MiB held
seven jobs for 20 minutes on an idle machine.

It leads its own process group: Ctrl-C on a `hold --at-most` ends the `hold` and
not the command.

## A command says how it ended

`build_lock.kept_endings: N` keeps the last N endings in `<path>.ended`
(`sentinela/src/endings.rs`): the name, when, how long it waited and ran, and
its exit code. Whoever waits for a job reads that and asks nobody. `0` is off.

## The evaluation runs apart from the build

nix holds a whole evaluation in memory until its build ends: 17 GB for 2.5 hours
on ryn, 2026-12-31. So `nix path-info --derivation` evaluates first and exits,
and the build reads nix's evaluation cache (22 MB). If it fails, the build
evaluates and reports. `evaluate_apart_seconds` bounds it; `0` is off.

The cache names a derivation without looking if it is still in the store. A
collection between the two processes failed a build on ryn on 2027-01-01 ("don't
know how to build these paths"). `evaluation_root` is the GC root that holds the
last evaluation; empty keeps none.

## A build left behind is stopped at start

A build leads its own process group, so a service restart does not reach it. At
start, `run` stops a `build` of its own `flake_url` whose parent is gone
(`sentinela/src/left_build.rs`), never a switch. `stop_left_builds: false` is off.

# Builds: the lock, and a build left behind

Up: [CLAUDE.md](../CLAUDE.md)

## The build lock goes to the one that waited longest

`hold` and `hand-switch` wait in one line beside the lock (`<path>.line`,
`sentinela/src/turns.rs`): a place is a locked file, so one whose waiter died is
passed over. `build_lock.in_order: false` is off: whoever asks first. The loop
keeps its place from tick to tick and leaves it when it has nothing to build.

## A build left behind is stopped at start

A build leads its own process group, so a service restart does not reach it. At
start, `run` stops a `build` of its own `flake_url` whose parent is gone
(`sentinela/src/left_build.rs`), never a switch. `stop_left_builds: false` is off.

---
kind: explanation
checked: 2026-12-06
---

# A new config is loaded by exiting between ticks

The service manager never restarts this daemon on activation (it performs the
activation), so `run` compares its config path's resolved target after every
tick and exits 0 when it moved; systemd `Restart=always` / launchd `KeepAlive`
start the new generation's daemon, and an open probation resumes from its
receipt. On nix-managed nodes the resolved target is a store path, so a nix
renderer that wants a BINARY bump to restart the daemon too makes the config
file's store path depend on the package (`main::config_moved`).

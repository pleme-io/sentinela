---
kind: reference
watches: sentinela-core/src/checks.rs
checked: 2026-10-26
seal: 64bb4f82354f
---

# Revision policy `green`: check reads

Answers are cached per revision: green and red forever, pending and blind for
`recheck_seconds`.

Checks are read over GitHub's REST API with curl, the token on stdin. A 401 /
403 is `checksBlind` naming the missing permission (Checks: read, Commit
statuses: read).

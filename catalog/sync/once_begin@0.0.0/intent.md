# sync/once_begin@0.0.0

Atomic one-time initialization state machine (`0 = UNINIT`, `1 = RUNNING`, `2 = DONE`; 8-byte aligned `u64`).

- Atomically transitions `0 -> 1` (`RUN_INIT = 1`) or observes `2` (`ALREADY_DONE = 0`) with acquire ordering (`lock cmpxchg` on `x86_64`, `ldaxr`/`stlxr` on `arm64`); returns `2` (`WAIT_RUNNING`) otherwise.

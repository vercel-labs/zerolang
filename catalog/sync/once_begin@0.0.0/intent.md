# sync/once_begin@0.0.0

One-time initialization state machine (`0 = UNINIT`, `1 = RUNNING`, `2 = DONE`).

- `0 -> 1`, returns `1` (`RUN_INIT`).
- `2 -> 2`, returns `0` (`ALREADY_DONE`).
- Any other value (e.g. `1`), leaves memory unchanged and returns `2` (`WAIT_RUNNING`).

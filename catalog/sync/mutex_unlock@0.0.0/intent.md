# sync/mutex_unlock@0.0.0

3-state futex mutex unlock (`0 = UNLOCKED`, `1 = LOCKED_NO_WAITERS`, `2 = LOCKED_CONTENDED`).

- If `state[0] == 0`, returns `2` (`ERR_NOT_LOCKED`) leaving memory unchanged.
- Otherwise resets `state[0] = 0` and returns `1` if `pre == 2` (wake waiter) or `0` otherwise.
- On `wasm32`, `state > 65528` returns `2` without touching linear memory.

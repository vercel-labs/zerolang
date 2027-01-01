# sync/mutex_try_lock@0.0.0

3-state futex mutex try-lock (`0 = UNLOCKED`, `1 = LOCKED_NO_WAITERS`, `2 = LOCKED_CONTENDED`).

- If `state[0] == 0`, stores `1` and returns `1` (acquired); otherwise leaves memory unchanged and returns `0`.
- On `wasm32`, `state > 65528` returns `0` without touching linear memory.

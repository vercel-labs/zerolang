# sync/mutex_try_lock@0.0.0

Atomic 3-state futex mutex try-lock (`0 = UNLOCKED`, `1 = LOCKED_NO_WAITERS`, `2 = LOCKED_CONTENDED`; 8-byte aligned `u64`).

- Atomically transitions `0 -> 1` with acquire ordering (`lock cmpxchg` on `x86_64`, `ldaxr`/`stlxr` loop on `arm64`) and returns `1` (acquired); otherwise returns `0` without modifying state.
- On unshared `wasm32`, `state > 65528` returns `0` without touching linear memory.

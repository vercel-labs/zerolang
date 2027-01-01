# sync/mutex_unlock@0.0.0

Atomic 3-state futex mutex unlock (`0 = UNLOCKED`, `1 = LOCKED_NO_WAITERS`, `2 = LOCKED_CONTENDED`; 8-byte aligned `u64`).

- Atomically transitions nonzero `old -> 0` with release ordering (`lock cmpxchg` CAS loop on `x86_64`, `ldaxr`/`stlxr` loop on `arm64`): returns `1` if `old == 2` (wake waiter), `0` otherwise, or `2` (`ERR_NOT_LOCKED`) if already `0`.
- On unshared `wasm32`, `state > 65528` returns `2` without touching linear memory.

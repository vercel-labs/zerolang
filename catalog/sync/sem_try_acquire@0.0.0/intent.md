# sync/sem_try_acquire@0.0.0

Atomic counting semaphore non-blocking acquire (8-byte aligned `u64`).

- Atomically subtracts `count` from `permits[0]` with acquire ordering (`lock cmpxchg` CAS loop on `x86_64`, `ldaxr`/`stlxr` loop on `arm64`) iff `count > 0 && permits[0] >= count`, returning `1` or `0`.

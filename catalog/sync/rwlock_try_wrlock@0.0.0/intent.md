# sync/rwlock_try_wrlock@0.0.0

Atomic reader-writer lock try-write-lock (`WRITE_LOCKED = 0x40000000`; 8-byte aligned `u64`).

- Atomically transitions `0 -> 0x40000000` with acquire ordering (`lock cmpxchg` on `x86_64`, `ldaxr`/`stlxr` loop on `arm64`) and returns `1`; else returns `0`.

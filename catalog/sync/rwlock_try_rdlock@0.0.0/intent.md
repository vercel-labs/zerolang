# sync/rwlock_try_rdlock@0.0.0

Atomic reader-writer lock try-read-lock (`0 = UNLOCKED`, `1..max_readers = readers`, `0x40000000 = WRITE_LOCKED`; 8-byte aligned `u64`).

- Atomically increments `state[0]` with acquire ordering (`lock cmpxchg` CAS loop on `x86_64`, `ldaxr`/`stlxr` loop on `arm64`) iff `state[0] < max_readers`, returning `1` (acquired) or `0`.

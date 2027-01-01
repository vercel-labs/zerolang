# sync/rwlock_try_rdlock@0.0.0

Reader-writer lock try-read-lock (`0 = UNLOCKED`, `1..max_readers = readers`, `0x40000000 = WRITE_LOCKED`, `0 <= max_readers <= 0x3fffffff`).

- If `state[0] < max_readers`, increments `state[0]` and returns `1`; else leaves memory unchanged and returns `0`.

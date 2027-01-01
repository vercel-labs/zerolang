# sync/rwlock_try_wrlock@0.0.0

Reader-writer lock try-write-lock (`WRITE_LOCKED = 0x40000000`).

- If `state[0] == 0`, stores `0x40000000` and returns `1`; else leaves memory unchanged and returns `0`.

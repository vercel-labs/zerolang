# sync/rwlock_unlock@0.0.0

Atomic unified reader/writer lock unlock (`WRITE_LOCKED = 0x40000000`; 8-byte aligned `u64`).

- Atomically releases writer (`0x40000000 -> 0`, returns `2`) or decrements reader (`1..0x3fffffff -> s - 1`, returns `1` if last reader else `0`) with release ordering (`lock cmpxchg` CAS loop on `x86_64`, `ldaxr`/`stlxr` loop on `arm64`), or returns `3` (`ERR_INVALID`).

# sync/barrier_arrive@0.0.0

Atomic reusable cyclic barrier arrival over a single 8-byte aligned packed `u64` control word (`low32 = arrived`, `high32 = epoch`).

- If `parties == 0`, returns `0` leaving memory unchanged.
- Atomically transitions `(arrived, epoch)` in one 64-bit CAS (`lock cmpxchg` on `x86_64`, `ldaxr`/`stlxr` on `arm64`): if `arrived >= parties - 1`, resets `arrived = 0`, increments `epoch`, and returns `2` (`LEADER`); else increments `arrived` and returns `1` (`FOLLOWER`).

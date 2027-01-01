# sync/condvar_signal@0.0.0

Atomic futex condition-variable signal / broadcast over a single 8-byte aligned packed `u64` control word (`low32 = seq`, `high32 = waiters`).

- Atomically increments `seq = (seq + 1) & 0xffffffff` and updates `waiters` in one 64-bit CAS (`lock cmpxchg` on `x86_64`, `ldaxr`/`stlxr` on `arm64`): returns `0` if `waiters == 0`, `pre.waiters` if `broadcast != 0` (clearing waiters), or `1` otherwise (decrementing waiters).

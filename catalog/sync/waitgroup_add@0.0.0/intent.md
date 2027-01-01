# sync/waitgroup_add@0.0.0

Atomic overflow- and underflow-safe WaitGroup counter update (`0 <= count, delta <= 0x7ffffffe`; 8-byte aligned `u64`).

- Atomically adds (`is_done == 0`) or subtracts (`is_done != 0`) `delta` with acq/rel ordering (`lock cmpxchg` CAS loop on `x86_64`, `ldaxr`/`stlxr` loop on `arm64`), returning the new count or `0x7fffffff` on overflow/underflow.

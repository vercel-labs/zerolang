# sync/sem_release@0.0.0

Atomic overflow-safe bounded counting semaphore release (8-byte aligned `u64`).

- Atomically adds `count` to `permits[0]` with release ordering (`lock cmpxchg` CAS loop on `x86_64`, `ldaxr`/`stlxr` loop on `arm64`) iff `permits[0] <= max_permits && count <= max_permits - permits[0]`, returning `1` or `0`.

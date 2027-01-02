# sync/seqlock_step@0.0.0

Atomic sequence lock write-begin / write-end transition (`even = published`, `odd = writer active`; 8-byte aligned `u64`).

- Atomically transitions `even -> odd` when `is_write_begin != 0` (acquire) or `odd -> even` when `is_write_begin == 0` (release) via `lock cmpxchg` (`x86_64`) or `ldaxr`/`stlxr` (`arm64`), returning `1` on success or `0` on invalid transition.

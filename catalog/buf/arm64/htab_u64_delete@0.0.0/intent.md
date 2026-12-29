# buf-arm64/htab_u64_delete@0.0.0

Linear-probes `states[0..cap)` and `keys[0..cap)` from `start_idx` for `target_key`; if found, marks `states[i] = 2` (`TOMBSTONE`) and returns `i`, else returns `-1` (absent) or `-22` (`-EINVAL`).

- 0 stack bytes, 0 callee-saved registers modified, zero in-memory pointers.

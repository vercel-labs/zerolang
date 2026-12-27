# buf-arm64/htab_u64_insert_slot@0.0.0

Linear-probes `states[0..cap)` and `keys[0..cap)` from `start_idx` to select the canonical insert/update slot for `target_key`: returns existing matching slot if present, else the first recycled `TOMBSTONE` or `EMPTY` slot, `-11` (`-EAGAIN`) if full, or `-22` (`-EINVAL`).

- 0 stack bytes, 0 callee-saved registers modified, zero in-memory pointers.

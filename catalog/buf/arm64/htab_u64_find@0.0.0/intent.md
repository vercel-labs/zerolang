# buf-arm64/htab_u64_find@0.0.0

Linear-probes `states[0..cap)` and 8-byte aligned `keys[0..cap)` (`cap <= 512`) from `start_idx` for `target_key`; returns matching slot index (`0..511`), `-1` if absent (stopping on `EMPTY`), or `-22` (`-EINVAL`) if `cap == 0 || start_idx >= cap`.

- 0 stack bytes, 0 callee-saved registers modified, zero in-memory pointers.

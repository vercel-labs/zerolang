# sort-arm64/dedup_u64@0.0.0

Compacts consecutive duplicate `u64` values in place in 8-byte aligned `arr[0..count)` (`count <= 512`), returning the new unique prefix length `0..count`.

- 0 stack bytes, 0 callee-saved registers modified.

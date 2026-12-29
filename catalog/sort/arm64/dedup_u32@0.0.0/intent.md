# sort-arm64/dedup_u32@0.0.0

Removes consecutive duplicate `u32` elements from `ptr[0..count)` in place, returning the deduplicated prefix length (`0..count`).

- Bounded-loop leaf over 4-byte aligned `u32` slices, 0 stack bytes, 0 callee-saved registers modified.

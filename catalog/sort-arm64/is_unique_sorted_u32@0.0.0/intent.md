# sort-arm64/is_unique_sorted_u32@0.0.0

Returns `1` iff the 4-byte aligned unsigned `u32` slice `ptr[0..count)` is strictly increasing (`ptr[i-1] < ptr[i]`), else `0`.

- Bounded-loop leaf over 4-byte aligned `u32` slices, 0 stack bytes, 0 callee-saved registers modified.

# sort-arm64/lower_bound_u32@0.0.0

Binary search on a sorted unsigned `u32` slice `ptr[0..count)`: returns the first index `0..count` where `ptr[i] >= (target & 0xffffffff)`.

- Bounded-loop leaf over 4-byte aligned `u32` slices, 0 stack bytes, 0 callee-saved registers modified.

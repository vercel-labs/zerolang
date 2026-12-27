# sort-arm64/reverse_u32@0.0.0

Reverses `count` 4-byte aligned `u32` words in `ptr[0..count)` in place, returning `count`.

- Bounded-loop leaf over 4-byte aligned `u32` slices, 0 stack bytes, 0 callee-saved registers modified.

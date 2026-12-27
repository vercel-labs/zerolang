# sort-arm64/reverse_u8@0.0.0

Reverses byte slice `buf[0..len)` (`len <= 4096`) in-place and returns `len`.

- Bounded loop, 0 stack bytes, 0 callee-saved registers modified.

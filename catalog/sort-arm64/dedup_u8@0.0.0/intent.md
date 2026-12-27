# sort-arm64/dedup_u8@0.0.0

Compacts consecutive duplicate bytes in `buf[0..len)` (`len <= 4096`) in-place and returns the new length `0..len`.

- Bounded loop, 0 stack bytes, 0 callee-saved registers modified.

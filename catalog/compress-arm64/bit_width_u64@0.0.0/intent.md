# compress-arm64/bit_width_u64@0.0.0

Computes the minimum bit width needed to represent an unsigned 64-bit integer (`0` for `x == 0`, otherwise `floor(log2(x)) + 1`, in `[0, 64]`).

- Straight-line binary search, zero stack bytes, zero callee-saved registers modified.
- Pure register-only routine with no memory accesses.

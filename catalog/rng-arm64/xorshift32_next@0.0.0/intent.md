# rng-arm64/xorshift32_next@0.0.0

Advances a 4-byte aligned Marsaglia 2003 32-bit xorshift state in-place (`^= <<13; ^= >>17; ^= <<5`) and returns the next `u32` zero-extended to 64 bits.

- Straight-line, 0 branches, 0 stack bytes, 0 callee-saved registers modified.

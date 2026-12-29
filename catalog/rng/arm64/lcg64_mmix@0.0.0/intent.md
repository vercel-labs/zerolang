# rng-arm64/lcg64_mmix@0.0.0

Advances an 8-byte aligned Knuth MMIX 64-bit LCG state in-place (`*state = *state * 6364136223846793005 + 1442695040888963407`) and returns the new 64-bit value.

- Straight-line, 0 branches, 0 stack bytes, 0 callee-saved registers modified.

# rng-arm64/pcg32_next@0.0.0

Advances a 16-byte aligned PCG-XSH-RR-64/32 state (`[state: u64, inc: u64]`, forcing `inc | 1` odd) in-place and returns the next 32-bit output zero-extended to 64 bits.

- Straight-line, 0 branches, 0 stack bytes, 0 callee-saved registers modified.

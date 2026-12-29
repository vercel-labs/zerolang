# crypto-arm64/ct_swap_u64@0.0.0

Branchless constant-time conditional swap of two 64-bit words in 16-byte aligned `pair[0..16)` when `(cond & 1) == 1`; returns `0`.

- Straight-line, branchless, constant-time, 0 stack bytes, 0 callee-saved registers modified.

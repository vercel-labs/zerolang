# math-arm64/midpoint_u64@0.0.0

Computes the overflow-free floor midpoint `(a & b) + ((a ^ b) >> 1)` of two unsigned 64-bit integers `a` and `b` across `[0, UINT64_MAX]` without branches.

- Straight-line, 0 stack bytes, 0 callee-saved registers modified.

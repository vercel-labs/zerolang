# time-arm64/duration_sub_sat@0.0.0

Computes the saturating difference of two unsigned 64-bit durations (`a >= b ? a - b : 0`).

- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
- Never wraps on underflow; saturates to `0`.

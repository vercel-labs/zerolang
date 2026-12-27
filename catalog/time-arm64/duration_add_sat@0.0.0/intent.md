# time-arm64/duration_add_sat@0.0.0

Computes the saturating sum of two unsigned 64-bit durations (`min(a + b, UINT64_MAX)`).

- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
- Never wraps on overflow; saturates to `0xffffffffffffffff`.

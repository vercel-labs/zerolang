# time-arm64/duration_mul_u32_sat@0.0.0

Multiplies an unsigned 64-bit duration `ns` by an unsigned 32-bit `factor` with saturation at `UINT64_MAX` (`min(ns * factor, UINT64_MAX)`).

- Zero stack bytes, zero callee-saved registers modified, pure straight-line arithmetic.

# time-arm64/duration_clamp@0.0.0

Clamps an unsigned 64-bit duration `val` to the inclusive range `[lo, hi]` (returning `lo` if `val < lo`, `hi` if `val > hi`, else `val`).

- Zero stack bytes, zero callee-saved registers modified, pure straight-line arithmetic.

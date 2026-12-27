# time-arm64/duration_from_us@0.0.0

Converts unsigned 64-bit microseconds to nanoseconds with saturation at `UINT64_MAX` (`min(us * 1_000, UINT64_MAX)`).

- Zero stack bytes, zero callee-saved registers modified, pure straight-line arithmetic.

# time-arm64/duration_from_sec@0.0.0

Converts unsigned 64-bit seconds to nanoseconds with saturation at `UINT64_MAX` (`min(sec * 1_000_000_000, UINT64_MAX)`).

- Zero stack bytes, zero callee-saved registers modified, pure straight-line arithmetic.

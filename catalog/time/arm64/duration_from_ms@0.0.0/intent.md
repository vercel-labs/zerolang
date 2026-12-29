# time-arm64/duration_from_ms@0.0.0

Converts milliseconds to nanoseconds with unsigned 64-bit saturation (`min(ms * 1_000_000, UINT64_MAX)`).

- Straight-line, zero stack bytes, zero callee-saved registers modified.

# time-arm64/duration_from_sec_nsec@0.0.0

Converts `(sec, nsec)` (`nsec` in `0..999_999_999`) to total nanoseconds with unsigned 64-bit saturation (`min(sec * 1_000_000_000 + nsec, UINT64_MAX)`).

- Straight-line, zero stack bytes, zero callee-saved registers modified.

# time/is_leap_year@0.0.0

## x86_64

Return `1` if the unsigned 32-bit proleptic Gregorian year in `edi` is a leap year (`(year % 4 == 0 && year % 100 != 0) || year % 400 == 0`), or `0` otherwise.

## arm64

Return `1` if the unsigned 32-bit proleptic Gregorian year in `w0` is a leap year (`(year % 4 == 0 && year % 100 != 0) || year % 400 == 0`), or `0` otherwise.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `year` -> `x0` = `is_leap`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 56 bytes.
- Parity counterpart of `time/is_leap_year@0.0.0`.

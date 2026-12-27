# time-arm64/days_from_civil AArch64 convention

- `x0`: unsigned 32-bit proleptic Gregorian year (`0..3999999`).
- `x1`: unsigned 32-bit month (`1..12`).
- `x2`: unsigned 32-bit day (`1..31`).
- Returns signed 64-bit days since `1970-01-01` in `x0`.
- Clobbers: x0, x3, x4, x5, x6, flags. Preserves: x1, x2, x7..x30, sp.

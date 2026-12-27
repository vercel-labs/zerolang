# time-arm64/day_of_year AArch64 convention

- `x0`: unsigned 32-bit proleptic Gregorian year (`0..4294967295`).
- `x1`: unsigned 32-bit month (`1..12`).
- `x2`: unsigned 32-bit day of month (`1..days_in_month(year, month)`).
- Returns 1-based ordinal day (`1..366`), or `0` on invalid date, zero-extended in `x0`.
- Clobbers: x0, x3, x4, x5, x6, flags. Preserves: x1, x2, x7..x30, sp.

# time-arm64/days_in_month AArch64 convention

- `x0`: unsigned 32-bit proleptic Gregorian year (`0..4294967295`).
- `x1`: unsigned 32-bit month (`1..12`, out-of-range returns `0`).
- Returns day count (`0` or `28..31`) zero-extended in `x0`.
- Clobbers: x0, x1, x2, x3, flags. Preserves: x4..x30, sp.

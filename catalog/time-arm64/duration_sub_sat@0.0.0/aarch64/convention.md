# time-arm64/duration_sub_sat AArch64 convention

- `x0`: unsigned 64-bit duration `a`.
- `x1`: unsigned 64-bit duration `b`.
- Returns `a >= b ? a - b : 0` in `x0`.
- Clobbers: x0, flags. Preserves: x1..x30, sp.

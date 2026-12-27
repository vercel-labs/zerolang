# time-arm64/duration_add_sat AArch64 convention

- `x0`: unsigned 64-bit duration `a`.
- `x1`: unsigned 64-bit duration `b`.
- Returns `min(a + b, UINT64_MAX)` in `x0`.
- Clobbers: x0, flags. Preserves: x1..x30, sp.

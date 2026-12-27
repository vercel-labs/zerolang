# time-arm64/iso8601_format_time AArch64 convention

- `x0`: non-null writable pointer (`span_bytes >= 8`, `align >= 1`).
- `x1`: unsigned 32-bit hour (`0..23`).
- `x2`: unsigned 32-bit minute (`0..59`).
- `x3`: unsigned 32-bit second (`0..60`).
- Writes `HH:MM:SS` to `dst[0..8)` and returns `8` in `x0`.
- Clobbers: x0, x4, x5, x6, x7. Preserves: x1, x2, x3, x8..x30, sp, flags.

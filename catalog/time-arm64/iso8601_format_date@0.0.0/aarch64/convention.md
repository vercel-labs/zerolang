# time-arm64/iso8601_format_date AArch64 convention

- `x0`: non-null writable pointer (`span_bytes >= 10`, `align >= 1`).
- `x1`: unsigned 32-bit year (`0..9999`).
- `x2`: unsigned 32-bit month (`1..12`).
- `x3`: unsigned 32-bit day (`1..31`).
- Writes `YYYY-MM-DD` to `dst[0..10)` and returns `10` in `x0`.
- Clobbers: x0, x4, x5, x6, x7. Preserves: x1, x2, x3, x8..x30, sp, flags.

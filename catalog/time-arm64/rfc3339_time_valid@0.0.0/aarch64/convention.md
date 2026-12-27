# time-arm64/rfc3339_time_valid AArch64 convention

- `x0`: non-null readable pointer (`span_bytes == x1`, `align >= 1`).
- `x1`: unsigned 64-bit buffer length in bytes (`0..profile.max_input_bytes`).
- Returns `1` if `len == 8` and `buf[0..8)` is valid RFC 3339 `HH:MM:SS`, else `0`, zero-extended in `x0`.
- Clobbers: x0, x2, x3, flags. Preserves: x1, x4..x30, sp.

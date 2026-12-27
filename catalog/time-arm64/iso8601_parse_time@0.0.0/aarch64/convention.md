# time-arm64/iso8601_parse_time AArch64 convention

- `x0`: non-null readable pointer (`span_bytes == x1`, `align >= 1`).
- `x1`: unsigned 64-bit buffer length (`0..profile.max_input_bytes`).
- Returns seconds since midnight (`0..86400`) or `-1` on invalid input in `x0`.
- Clobbers: x0, x2, x3, x4, x5, flags. Preserves: x1, x6..x30, sp.

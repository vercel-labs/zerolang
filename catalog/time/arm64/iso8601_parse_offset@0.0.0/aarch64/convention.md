# time-arm64/iso8601_parse_offset AArch64 convention

- `x0`: non-null readable pointer (`span_bytes == x1`, `align >= 1`).
- `x1`: unsigned 64-bit buffer length (`0..profile.max_input_bytes`).
- Returns signed offset seconds (`-86340..86340`) or `-86400` on invalid input in `x0`.
- Clobbers: x0, x2, x3, x4, x5, x6, flags. Preserves: x1, x7..x30, sp.

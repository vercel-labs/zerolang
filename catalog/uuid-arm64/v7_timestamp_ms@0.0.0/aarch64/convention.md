# uuid-arm64/v7_timestamp_ms AArch64 convention

- `x0`: non-null readable pointer (`span_bytes >= 16`, `align >= 1`).
- Returns the 48-bit big-endian millisecond timestamp from `buf[0..6)` zero-extended in `x0`.
- Clobbers: x0, x1, x2. Preserves: x3..x30, sp, flags.

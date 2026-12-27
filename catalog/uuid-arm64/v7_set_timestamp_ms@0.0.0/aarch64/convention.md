# uuid-arm64/v7_set_timestamp_ms AArch64 convention

- `x0`: non-null read-write pointer (`span_bytes >= 16`, `align >= 1`).
- `x1`: unsigned 64-bit millisecond timestamp (`0..281474976710655`).
- Writes big-endian 48-bit timestamp to `buf[0..6)`, preserves `buf[6..16)`, and returns `0` in `x0`.
- Clobbers: x0, x2. Preserves: x1, x3..x30, sp, flags.

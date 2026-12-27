# uuid-arm64/version AArch64 convention

- `x0`: non-null readable pointer (`span_bytes >= 16`, `align >= 1`).
- Returns `(buf[6] >> 4) & 0x0f` (`0..15`) zero-extended in `x0`.
- Clobbers: x0. Preserves: x1..x30, sp, flags.

# uuid-arm64/is_nil AArch64 convention

- `x0`: non-null readable pointer (`span_bytes >= 16`, `align >= 1`).
- Returns `1` if all 16 bytes in `buf[0..16)` are zero, else `0`, zero-extended in `x0`.
- Clobbers: x0, x1. Preserves: x2..x30, sp, flags.

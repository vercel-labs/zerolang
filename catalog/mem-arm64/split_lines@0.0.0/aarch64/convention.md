# mem-arm64/split_lines AArch64 convention

- `x0`: non-null readable pointer (`span_bytes = x1`, `align >= 1`), disjoint from `x2`.
- `x1`: unsigned 64-bit byte length (`0 <= len <= profile.max_copy_bytes`).
- `x2`: non-null writable pointer (`span_bytes = x1 * 8`, `align >= 8`), disjoint from `x0`.
- Returns number of packed `{u32 start, u32 len}` line spans written in `x0` (`0 <= line_count <= profile.max_copy_bytes`).
- Clobbers: x0, x3, x4, x5, x6, x7, flags. Preserves: x1, x2, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

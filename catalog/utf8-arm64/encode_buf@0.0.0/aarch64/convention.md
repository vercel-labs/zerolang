# utf8-arm64/encode_buf AArch64 convention

- `x0`: non-null writable UTF-8 byte pointer (`span_bytes = x2`, `align >= 1`), disjoint from `x1`.
- `x1`: non-null readable `u32` scalar array pointer (`span_bytes = x2`, `align >= 4`), disjoint from `x0`.
- `x2`: unsigned 64-bit source byte length (`0 <= src_bytes <= profile.max_copy_bytes`).
- Returns total UTF-8 bytes written in `x0` (`0..src_bytes`), or `-1` on any invalid scalar value.
- Clobbers: x0, x3, x4, x5, x6, x7, flags. Preserves: x1, x2, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

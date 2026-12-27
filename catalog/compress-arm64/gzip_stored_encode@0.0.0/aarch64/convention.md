# compress-arm64/gzip_stored_encode AArch64 convention

- `x0`: non-null writable destination pointer (`span_bytes = x2 + 23`, `align >= 1`), disjoint from `x1`.
- `x1`: non-null readable source pointer (`span_bytes = x2`, `align >= 1`), disjoint from `x0`.
- `x2`: unsigned 64-bit source length (`0 <= src_len <= 4073`).
- Returns total gzip stream bytes written (`src_len + 23`, in `[23, 4096]`) in `x0`.
- Clobbers: x0, x3, x4, x5, x6, x7, x8, flags. Preserves: x1, x2, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

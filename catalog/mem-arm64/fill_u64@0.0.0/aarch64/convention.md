# mem-arm64/fill_u64 AArch64 convention

- `x0`: non-null writable pointer (`span_bytes = x1 * 8`, `align >= 8`).
- `x1`: unsigned 64-bit element count (`0 <= count <= profile.max_copy_bytes`).
- `x2`: unsigned 64-bit fill value.
- Returns `count` (elements written) in `x0`.
- Clobbers: x0, x3, flags. Preserves: x1, x2, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

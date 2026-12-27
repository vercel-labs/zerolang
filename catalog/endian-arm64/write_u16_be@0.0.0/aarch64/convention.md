# endian-arm64/write_u16_be AArch64 convention

- `x0`: non-null writable pointer (`span_bytes >= 2`, `align >= 1`).
- `x1`: unsigned 16-bit integer value.
- Returns `2` (bytes written) in `x0`.
- Clobbers: x0, x2. Preserves: x1, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp, flags.

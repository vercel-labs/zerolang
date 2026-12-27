# mem-arm64/xor_copy AArch64 convention

- `x0`: non-null writable destination pointer (`span_bytes = x2`, `align >= 1`), disjoint from `x1`.
- `x1`: non-null readable source pointer (`span_bytes = x2`, `align >= 1`), disjoint from `x0`.
- `x2`: unsigned 64-bit byte length (`0 <= len <= profile.max_copy_bytes`).
- `x3`: unsigned 8-bit XOR mask byte (`0..255`).
- Returns `len` (bytes written) in `x0`.
- Clobbers: x0, x3, x4, x5, flags. Preserves: x1, x2, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

# compress-arm64/zlib_cmf_valid AArch64 convention

- `x0`: unsigned 8-bit zlib CMF byte (`0..255`).
- Returns `1` if valid DEFLATE CMF (`CM == 8 && CINFO <= 7`), else `0`, in `x0`.
- Clobbers: x0, x1, flags. Preserves: x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

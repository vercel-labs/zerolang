# codec-arm64/b32_encode_char AArch64 convention

- `x0`: unsigned 8-bit index (`0..255`).
- Returns RFC 4648 §6 Base32 ASCII byte (`0x32..0x37` or `0x41..0x5A`) in `x0`, or `-1` if `>= 32`.
- Clobbers: x0, flags. Preserves: x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

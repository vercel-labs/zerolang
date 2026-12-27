# json-arm64/unescape_char AArch64 convention

- `x0`: unsigned 8-bit escape selector byte (`0..255`).
- Returns signed 64-bit decoded byte (`0x08..0x5C`) in `x0`, or `-1` if invalid.
- Clobbers: x0, flags. Preserves: x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

# codec-arm64/b32_decode_char AArch64 convention

- `x0`: unsigned 8-bit byte (`0..255`).
- Returns RFC 4648 §6 5-bit value (`0..31`) in `x0`, or `-1` if not a valid Base32 data symbol.
- Clobbers: x0, x1, flags. Preserves: x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

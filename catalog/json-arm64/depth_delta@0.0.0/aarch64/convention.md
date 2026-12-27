# json-arm64/depth_delta AArch64 convention

- `x0`: unsigned 8-bit byte (`0..255`).
- Returns signed 64-bit integer in `x0`: `+1` for `0x7B`/`0x5B`, `-1` for `0x7D`/`0x5D`, else `0`.
- Clobbers: x0, flags. Preserves: x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

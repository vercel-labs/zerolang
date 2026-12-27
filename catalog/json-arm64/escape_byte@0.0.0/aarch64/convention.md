# json-arm64/escape_byte AArch64 convention

- `x0`: non-null writable pointer (`regions: [scratch, arena, framebuf, stack]`, `span_bytes >= 6`, `align >= 1`).
- `x1`: unsigned 8-bit byte (`0..255`).
- Returns exact byte count written (`1`, `2`, or `6`) in `x0`.
- Clobbers: x0, x2, x3, flags. Preserves: x1, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

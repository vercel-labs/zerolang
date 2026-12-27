# compress-arm64/bit_width_u64 AArch64 convention

- `x0`: unsigned 64-bit integer `x`.
- Returns bit width in `x0` (`0 <= bit_width <= 64`).
- Clobbers: x0, x2, x3. Preserves: x1, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp, flags.

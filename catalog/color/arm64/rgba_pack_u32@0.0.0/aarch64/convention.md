# color-arm64/rgba_pack_u32 AArch64 convention

- ABI: `x0 = r`, `x1 = g`, `x2 = b`, `x3 = a` (`0..255`) -> `x0 = argb` (`0xAARRGGBB`).
- Clobbers: x0, x4. Preserves: x1, x2, x3, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp, flags.

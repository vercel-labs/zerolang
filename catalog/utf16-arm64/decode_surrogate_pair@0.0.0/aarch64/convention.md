# utf16-arm64/decode_surrogate_pair AArch64 convention

- ABI: `x0 = hi`, `x1 = lo` (`0..65535`) -> `x0 = cp` (`-1 | 0x10000..0x10ffff`).
- Clobbers: x0, x2, x3, flags. Preserves: x1, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

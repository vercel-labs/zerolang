# rat-arm64/cmp_u32 AArch64 convention

- ABI: `x0=n1, x1=d1, x2=n2, x3=d2` (`u32`) -> `x0 = ord` (`0..3`).
- Clobbers: x0, x1, x2, x3, x4, x5, flags. Preserves: x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

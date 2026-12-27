# net-arm64/ipv4_in_cidr AArch64 convention

- ABI: `x0 = addr` (`u32`), `x1 = net` (`u32`), `x2 = prefix_len` (`0..32`) -> `x0 = in_cidr` (`0 | 1`).
- Clobbers: x0, x3, x4. Preserves: x1, x2, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp, flags.

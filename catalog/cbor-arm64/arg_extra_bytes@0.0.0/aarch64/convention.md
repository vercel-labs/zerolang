# cbor-arm64/arg_extra_bytes AArch64 convention

- ABI: `x0 = ib` (`0..255`) -> `x0 = extra` (`-1`, `0`, `1`, `2`, `4`, `8`).
- Clobbers: x0, x1, flags. Preserves: x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

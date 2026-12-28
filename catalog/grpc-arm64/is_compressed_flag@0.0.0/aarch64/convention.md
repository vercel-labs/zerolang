# grpc-arm64/is_compressed_flag AArch64 convention

- ABI: `x0 = b0` (`0..255`) -> `x0 = flag` (`-1 | 0 | 1`).
- Clobbers: x0, flags. Preserves: x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

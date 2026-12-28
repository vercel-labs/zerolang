# riff-arm64/chunk_padded_size AArch64 convention

- ABI: `x0 = dlen` (`u32`) -> `x0 = total` (`-1` or `8..2147483640`).
- Clobbers: x0, x1, flags. Preserves: x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

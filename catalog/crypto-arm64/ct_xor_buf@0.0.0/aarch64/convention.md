# crypto-arm64/ct_xor_buf AArch64 convention

- Parameters: `x0` = `dst`, `x1` = `mask`, `x2` = `len`.
- Return: `x0` = `written`.
- Clobbers: x0, x3, x4, x5, flags. Preserves: x1, x2, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

# buf-arm64/bitset_clear AArch64 convention

- Parameters: `x0` = `bits`, `x1` = `len`, `x2` = `bit_idx`.
- Return: `x0` = `status`.
- Clobbers: x0, x3, x4, x5, x6, flags. Preserves: x1, x2, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

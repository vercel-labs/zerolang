# codec-arm64/leb128_decode_u64 AArch64 convention

- Parameters: `x0` = `out_val`, `x1` = `src`, `x2` = `len`.
- Return: `x0` = `consumed_or_err`.
- Clobbers: x0, x3, x4, x5, x6, x7, flags. Preserves: x1, x2, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

# utf8-arm64/is_valid_scalar AArch64 convention

- `x0`: unsigned 32-bit code point `cp` (`0..0xffffffff`).
- Returns `1` if `cp <= 0x10ffff` and not in `0xd800..0xdfff`, else `0`, in `x0`.
- Clobbers: x0, x1, flags. Preserves: x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

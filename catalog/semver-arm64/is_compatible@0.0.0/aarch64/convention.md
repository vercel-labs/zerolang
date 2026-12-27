# semver-arm64/is_compatible AArch64 convention

- `x0`: a (ptr).
- `x1`: b (ptr).
- Returns `compatible` in `x0`.
- Clobbers: x0, x2, x3, flags. Preserves: x1, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

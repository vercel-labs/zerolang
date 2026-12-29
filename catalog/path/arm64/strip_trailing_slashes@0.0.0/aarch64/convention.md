# path-arm64/strip_trailing_slashes AArch64 convention

- `x0`: non-null readable pointer (`span_bytes = x1`, `align >= 1`).
- `x1`: unsigned byte length (`0..profile.max_input_bytes`).
- Returns `x0`: trimmed byte length in `0..len` (preserving root `"/"` as `1`).
- Clobbers: x0, x2, x3, x4, flags. Preserves: x1, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

# http-arm64/header_colon AArch64 convention

- `x0`: non-null readable pointer (`span_bytes >= x1`, `align >= 1`).
- `x1`: unsigned 64-bit byte length (`0..profile.max_input_bytes`).
- Returns signed 64-bit offset of `':'` (`1..len-1`) after valid `1*tchar` field-name in `x0`, or `-1` if invalid.
- Clobbers: x0, x2, x3, x4, x5, x6, flags. Preserves: x1, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

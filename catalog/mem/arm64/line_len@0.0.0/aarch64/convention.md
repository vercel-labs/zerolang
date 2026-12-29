# mem-arm64/line_len AArch64 convention

- `x0`: non-null readable pointer (`span_bytes = x1`, `align >= 1`).
- `x1`: unsigned 64-bit byte length (`0 <= len <= profile.max_input_bytes`).
- Returns index of first `0x0a` byte, or `len` if absent, in `x0` (`0 <= line_len <= profile.max_input_bytes`).
- Clobbers: x0, x2, x3, flags. Preserves: x1, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

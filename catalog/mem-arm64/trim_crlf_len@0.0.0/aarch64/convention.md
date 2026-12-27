# mem-arm64/trim_crlf_len AArch64 convention

- `x0`: non-null readable pointer (`span_bytes = x1`, `align >= 1`).
- `x1`: unsigned 64-bit byte length (`0 <= len <= profile.max_input_bytes`).
- Returns trimmed length without trailing `0x0d`/`0x0a` bytes in `x0` (`0 <= trimmed_len <= profile.max_input_bytes`).
- Clobbers: x0, x2, x3, flags. Preserves: x1, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.

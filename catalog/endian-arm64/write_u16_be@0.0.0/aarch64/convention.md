# endian-arm64/write_u16_be AArch64 convention

- `x0`: non-null writable pointer (`span_bytes >= 2`, `align >= 1`).
- `x1`: unsigned 16-bit integer value.
- Returns `2` (bytes written) in `x0`.
- Clobbers: x0, x2. Preserves all other GPRs, `sp`, and `flags`.

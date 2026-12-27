# endian-arm64/write_u32_be AArch64 convention

- `x0`: non-null writable pointer (`span_bytes >= 4`, `align >= 1`).
- `x1`: unsigned 32-bit integer value.
- Returns `4` (bytes written) in `x0`.
- Clobbers: x0, x2. Preserves all other GPRs, `sp`, and `flags`.

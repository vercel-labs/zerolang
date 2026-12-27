# endian-arm64/read_u16_be AArch64 convention

- `x0`: non-null readable pointer (`span_bytes >= 2`, `align >= 1`).
- Returns unsigned 16-bit big-endian integer zero-extended in `x0`.
- Clobbers: x0, x1, x2. Preserves all other GPRs, `sp`, and `flags`.

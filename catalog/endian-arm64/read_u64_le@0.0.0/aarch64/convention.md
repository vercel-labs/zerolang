# endian-arm64/read_u64_le AArch64 convention

- `x0`: non-null readable pointer (`span_bytes >= 8`, `align >= 1`).
- Returns unsigned 64-bit little-endian integer zero-extended in `x0`.
- Clobbers: x0. Preserves all other GPRs, `sp`, and `flags`.

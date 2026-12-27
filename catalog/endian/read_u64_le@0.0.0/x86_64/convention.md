# endian/read_u64_le x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes >= 8`, `align >= 1`).
- Returns unsigned 64-bit little-endian integer zero-extended in `rax`.
- Clobbers: rax. Preserves all callee-saved and remaining caller-saved GPRs.

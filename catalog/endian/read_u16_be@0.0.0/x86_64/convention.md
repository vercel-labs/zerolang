# endian/read_u16_be x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes >= 2`, `align >= 1`).
- Returns unsigned 16-bit big-endian integer zero-extended in `rax`.
- Clobbers: rax, rdx, flags. Preserves all callee-saved and remaining caller-saved GPRs.

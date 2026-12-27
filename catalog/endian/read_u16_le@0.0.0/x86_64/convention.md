# endian/read_u16_le x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes >= 2`, `align >= 1`).
- Returns unsigned 16-bit little-endian integer zero-extended in `rax`.
- Clobbers: rax. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rdx, rsi, rdi, r8, r9, r10, r11, flags.

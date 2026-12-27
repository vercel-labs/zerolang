# endian/read_u64_be x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes >= 8`, `align >= 1`).
- Returns unsigned 64-bit big-endian integer zero-extended in `rax`.
- Clobbers: rax, rdx, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rsi, rdi, r8, r9, r10, r11.

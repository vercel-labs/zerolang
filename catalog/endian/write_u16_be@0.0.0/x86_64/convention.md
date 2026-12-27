# endian/write_u16_be x86-64 convention

- `rdi`: non-null writable pointer (`span_bytes >= 2`, `align >= 1`).
- `rsi`: unsigned 16-bit integer value.
- Returns `2` (bytes written) in `rax`.
- Clobbers: rax, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rdx, rsi, rdi, r8, r9, r10, r11.

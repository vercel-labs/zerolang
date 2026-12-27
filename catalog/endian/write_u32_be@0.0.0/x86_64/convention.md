# endian/write_u32_be x86-64 convention

- `rdi`: non-null writable pointer (`span_bytes >= 4`, `align >= 1`).
- `rsi`: unsigned 32-bit integer value.
- Returns `4` (bytes written) in `rax`.
- Clobbers: rax, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rdx, rsi, rdi, r8, r9, r10, r11.

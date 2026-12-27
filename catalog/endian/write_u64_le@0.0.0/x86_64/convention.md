# endian/write_u64_le x86-64 convention

- `rdi`: non-null writable pointer (`span_bytes >= 8`, `align >= 1`).
- `rsi`: unsigned 64-bit integer value.
- Returns `8` (bytes written) in `rax`.
- Clobbers: rax. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rdx, rsi, rdi, r8, r9, r10, r11, flags.

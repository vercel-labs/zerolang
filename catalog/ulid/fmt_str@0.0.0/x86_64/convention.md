# ulid/fmt_str x86-64 convention

- `rdi`: src (ptr).
- `rsi`: dst (ptr).
- Returns `status` in `rax`.
- Clobbers: rax, rcx, rdx, r8, r9, flags. Preserves: rbx, rsp, rbp, rsi, rdi, r10, r11, r12, r13, r14, r15.

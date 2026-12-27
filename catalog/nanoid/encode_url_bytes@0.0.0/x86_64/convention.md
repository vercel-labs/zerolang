# nanoid/encode_url_bytes x86-64 convention

- `rdi`: src (ptr).
- `rsi`: dst (ptr).
- `rdx`: len (int).
- Returns `status` in `rax`.
- Clobbers: rax, rcx, flags. Preserves: rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15.

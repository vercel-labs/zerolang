# nanoid/url_char_from_idx x86-64 convention

- `rdi`: idx (int).
- Returns `ch` in `rax`.
- Clobbers: rax, flags. Preserves: rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15.

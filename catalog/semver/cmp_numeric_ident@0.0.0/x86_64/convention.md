# semver/cmp_numeric_ident x86-64 convention

- `rdi`: a (ptr).
- `rsi`: a_len (int).
- `rdx`: b (ptr).
- `rcx`: b_len (int).
- Returns `order` in `rax`.
- Clobbers: rax, r8, r9, flags. Preserves: rcx, rdx, rbx, rsp, rbp, rsi, rdi, r10, r11, r12, r13, r14, r15.

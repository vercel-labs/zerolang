# semver/has_v_prefix x86-64 convention

- `rdi`: buf (ptr).
- `rsi`: len (int).
- Returns `has_prefix` in `rax`.
- Clobbers: rax, flags. Preserves: rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15.

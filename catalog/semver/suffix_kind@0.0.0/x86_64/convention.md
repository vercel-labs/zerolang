# semver/suffix_kind x86-64 convention

- `rdi`: buf (ptr).
- `rsi`: len (int).
- Returns `kind` in `rax`.
- Clobbers: rax, rcx, r8, r9, flags. Preserves: rdx, rbx, rsp, rbp, rsi, rdi, r10, r11, r12, r13, r14, r15.

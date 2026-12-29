# semver/parse_core x86-64 convention

- `rdi`: src (ptr).
- `rsi`: len (int).
- `rdx`: dst (ptr).
- Returns `ok` in `rax`.
- Clobbers: rax, rcx, r8, r9, r10, r11, flags. Preserves: rdx, rbx, rsp, rbp, rsi, rdi, r12, r13, r14, r15.

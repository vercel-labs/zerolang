# semver/build_meta_valid x86-64 convention

- `rdi`: buf (ptr).
- `rsi`: len (int).
- Returns `valid` in `rax`.
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rbx, rsp, rbp, rsi, rdi, r9, r10, r11, r12, r13, r14, r15.

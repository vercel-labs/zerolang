# time/civil_eq x86-64 convention

- `rdi`: a (ptr).
- `rsi`: b (ptr).
- Returns `equal` in `rax`.
- Clobbers: rax, rdx, flags. Preserves: rcx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15.

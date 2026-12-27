# cron/bit_test x86-64 convention

- `rdi`: mask (int).
- `rsi`: bit (int).
- Returns `set` in `rax`.
- Clobbers: rax, rcx, flags. Preserves: rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15.

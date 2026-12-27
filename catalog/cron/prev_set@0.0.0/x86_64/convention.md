# cron/prev_set x86-64 convention

- `rdi`: mask (int).
- `rsi`: start (int).
- Returns `prev` in `rax`.
- Clobbers: rax, rcx, rdx, rsi, flags. Preserves: rbx, rsp, rbp, rdi, r8, r9, r10, r11, r12, r13, r14, r15.

# cron/matches_5field x86-64 convention

- `rdi`: sched (ptr).
- `rsi`: minute (int).
- `rdx`: hour (int).
- `rcx`: dom (int).
- `r8`: month (int).
- `r9`: dow (int).
- Returns `matches` in `rax`.
- Clobbers: rax, rcx, r10, r11, flags. Preserves: rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r12, r13, r14, r15.

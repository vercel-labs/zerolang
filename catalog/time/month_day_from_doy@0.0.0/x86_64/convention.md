# time/month_day_from_doy x86-64 convention

- `rdi`: is_leap (int).
- `rsi`: doy (int).
- Returns `packed` in `rax`.
- Clobbers: rax, rcx, rdx, flags. Preserves: rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15.

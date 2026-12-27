# time/iso_weekday_from_days x86-64 convention

- `rdi`: days (int).
- Returns `iso_weekday` in `rax`.
- Clobbers: rax, rcx, rdx, flags. Preserves: rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15.

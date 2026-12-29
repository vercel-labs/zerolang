# time/unix_from_days_hms x86-64 convention

- `rdi`: days (int).
- `rsi`: hour (int).
- `rdx`: minute (int).
- `rcx`: second (int).
- Returns `unix_sec` in `rax`.
- Clobbers: rax, rcx, rdx, rsi, flags. Preserves: rbx, rsp, rbp, rdi, r8, r9, r10, r11, r12, r13, r14, r15.

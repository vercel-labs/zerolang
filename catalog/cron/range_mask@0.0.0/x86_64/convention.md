# cron/range_mask x86-64 convention

- `rdi`: lo (int).
- `rsi`: hi (int).
- `rdx`: step (int).
- Returns `mask` in `rax`.
- Clobbers: rax, rcx, rdx, rsi, r8, r9, flags. Preserves: rbx, rsp, rbp, rdi, r10, r11, r12, r13, r14, r15.

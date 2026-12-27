# time/iso_weeks_in_year x86-64 convention

- `rdi`: year (int).
- Returns `weeks` in `rax`.
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rbx, rsp, rbp, rsi, rdi, r9, r10, r11, r12, r13, r14, r15.

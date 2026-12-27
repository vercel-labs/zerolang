# time/unix_to_hms x86-64 convention

- `rdi`: sec_of_day (int).
- Returns `packed` in `rax`.
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rbx, rsp, rbp, rsi, rdi, r9, r10, r11, r12, r13, r14, r15.

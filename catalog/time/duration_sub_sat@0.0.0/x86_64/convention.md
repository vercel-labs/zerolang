# time/duration_sub_sat x86-64 convention

- `rdi`: unsigned 64-bit duration `a`.
- `rsi`: unsigned 64-bit duration `b`.
- Returns `a >= b ? a - b : 0` in `rax`.
- Clobbers: rax, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rdx, rsi, rdi, r8, r9, r10, r11.

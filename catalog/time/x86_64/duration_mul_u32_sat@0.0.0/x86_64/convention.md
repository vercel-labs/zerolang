# time/duration_mul_u32_sat x86-64 convention

- `rdi`: ns (int).
- `rsi`: factor (int).
- Returns `product` in `rax`.
- Clobbers: rax, rcx, rdx, flags. Preserves: rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15.

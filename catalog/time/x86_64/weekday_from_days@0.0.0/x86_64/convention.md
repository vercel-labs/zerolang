# time/weekday_from_days x86-64 convention

- `rdi`: 64-bit two's-complement days since `1970-01-01` (`-1505000000..1505000000`).
- Returns weekday (`0` = Sunday .. `6` = Saturday) zero-extended in `rax`.
- Clobbers: rax, rcx, rdx, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdi, rsi, r8, r9, r10, r11.

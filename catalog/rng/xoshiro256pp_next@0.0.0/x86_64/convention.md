# rng/xoshiro256pp_next x86-64 convention

- Parameter: `rdi` = `state` (32 B, align 8).
- Return: `rax` = `value`.
- Clobbers: rax, rcx, rdx, rsi, r8, r9, r10, r11, flags. Preserves: rdi, rbx, rbp, rsp, r12, r13, r14, r15.

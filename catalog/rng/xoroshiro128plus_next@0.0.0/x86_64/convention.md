# rng/xoroshiro128plus_next x86-64 convention

- Parameter: `rdi` = `state` (16 B, align 8).
- Return: `rax` = `value`.
- Clobbers: rax, rcx, rdx, r8, r9, flags. Preserves: rsi, rdi, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

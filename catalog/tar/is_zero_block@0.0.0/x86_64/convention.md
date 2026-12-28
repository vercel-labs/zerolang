# tar/is_zero_block x86-64 convention

- ABI: `rdi = blk` (readable, span `rsi`), `rsi = len` -> `rax = is_zero` (`0 | 1`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

# jwt/dot2_off x86-64 convention

- ABI: `rdi = tok` (readable, span `rsi`), `rsi = len` -> `rax = dot2` (`-1` or `3..len-2`).
- Clobbers: rax, rcx, rdx, r8, r9, flags. Preserves: rsi, rdi, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

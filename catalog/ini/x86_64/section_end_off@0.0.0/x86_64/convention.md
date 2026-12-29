# ini/section_end_off x86-64 convention

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = close_off` (`-1` or `2..len-1`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

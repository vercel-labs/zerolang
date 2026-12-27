# email/at_split_off x86-64 convention

- ABI: `rdi = addr` (readable, span `rsi`), `rsi = len` -> `rax = at_off` (`-1` or `1..64`).
- Clobbers: rax, rcx, r8, flags. Preserves: rdx, rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

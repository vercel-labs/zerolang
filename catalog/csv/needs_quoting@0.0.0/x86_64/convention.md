# csv/needs_quoting x86-64 convention

- ABI: `rdi = field` (readable, span `rsi`), `rsi = len` -> `rax = needs_quote` (`0 | 1`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

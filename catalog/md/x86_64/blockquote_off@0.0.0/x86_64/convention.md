# md/blockquote_off x86-64 convention

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = content_off` (`-1` or `1..5`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

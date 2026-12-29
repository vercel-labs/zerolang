# email/plus_tag_off x86-64 convention

- ABI: `rdi = local` (readable, span `rsi`), `rsi = len` -> `rax = plus_off` (`-1` or `1..len-1`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

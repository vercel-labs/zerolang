# mime/type_slash_off x86-64 convention

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = slash_off` (`-1` or `1..len-2`).
- Clobbers: rax, rcx, rdx, r8, r9, flags. Preserves: rsi, rdi, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

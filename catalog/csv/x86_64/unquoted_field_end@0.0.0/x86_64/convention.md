# csv/unquoted_field_end x86-64 convention

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = end_off` (`-1` or `0..len`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

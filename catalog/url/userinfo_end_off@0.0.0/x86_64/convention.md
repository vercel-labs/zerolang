# url/userinfo_end_off x86-64 convention

- ABI: `rdi = auth` (readable, span `rsi`), `rsi = len` -> `rax = at_off` (`-1` or `0..len-1`).
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

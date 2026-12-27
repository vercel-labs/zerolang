# email/angle_addr_off x86-64 convention

- ABI: `rdi = hdr` (readable, span `rsi`), `rsi = len` -> `rax = addr_off` (`-1` or `1..len-2`).
- Clobbers: rax, rcx, r8, flags. Preserves: rdx, rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

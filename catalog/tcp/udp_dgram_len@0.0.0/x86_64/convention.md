# tcp/udp_dgram_len x86-64 convention

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = ulen` (`-1 | 8..65535`).
- Clobbers: rax, rdx, flags. Preserves: rcx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

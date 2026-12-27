# cli/parse_port_u16 x86-64 convention

- ABI: `rdi = arg` (readable, span `rsi`), `rsi = len` -> `rax = port` (`-1` or `1..65535`).
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

# dns/wire_name_len x86-64 convention

- ABI: `rdi = pkt` (readable, span `rsi`), `rsi = len` -> `rax = wire_len` (`-1` or `1..255`).
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

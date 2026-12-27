# dns/compression_ptr_off x86-64 convention

- ABI: `rdi = pkt` (readable, span `rsi`), `rsi = len` -> `rax = offset` (`-1` or `0..16383`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

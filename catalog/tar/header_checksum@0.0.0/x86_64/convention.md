# tar/header_checksum x86-64 convention

- ABI: `rdi = hdr` (readable, span `rsi`), `rsi = len` -> `rax = chksum` (`-1` or `256..130560`).
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

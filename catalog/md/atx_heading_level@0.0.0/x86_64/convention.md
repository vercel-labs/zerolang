# md/atx_heading_level x86-64 convention

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = level` (`0..6`).
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

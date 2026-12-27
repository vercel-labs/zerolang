# regex/is_anchored x86-64 convention

- ABI: `rdi = pat` (readable, span `rsi`), `rsi = len` -> `rax = mask` (`0..3`).
- Clobbers: rax, rcx, rdx, r8, r9, flags. Preserves: rsi, rdi, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

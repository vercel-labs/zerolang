# color/rgb_hex_parse x86-64 convention

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = rgb` (`-1` or `0..0xffffff`).
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

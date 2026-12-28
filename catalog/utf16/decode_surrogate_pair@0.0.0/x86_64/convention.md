# utf16/decode_surrogate_pair x86-64 convention

- ABI: `rdi = hi`, `rsi = lo` (`0..65535`) -> `rax = cp` (`-1 | 0x10000..0x10ffff`).
- Clobbers: rax, rdx, flags. Preserves: rcx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

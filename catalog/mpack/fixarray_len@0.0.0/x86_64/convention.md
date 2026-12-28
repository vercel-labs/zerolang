# mpack/fixarray_len x86-64 convention

- ABI: `rdi = b` (`0..255`) -> `rax = alen` (`-1` or `0..15`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

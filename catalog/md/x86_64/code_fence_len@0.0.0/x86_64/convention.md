# md/code_fence_len x86-64 convention

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = fence_len` (`0` or `3..len`).
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

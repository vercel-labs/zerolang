# chan/ring_mask x86-64 convention

- ABI: `rdi = cap` (`u32`) -> `rax = mask` (`-1 | 0..2147483647`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

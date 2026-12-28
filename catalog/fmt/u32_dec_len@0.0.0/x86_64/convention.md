# fmt/u32_dec_len x86-64 convention

- ABI: `rdi = v` (`u32`) -> `rax = digits` (`1..10`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

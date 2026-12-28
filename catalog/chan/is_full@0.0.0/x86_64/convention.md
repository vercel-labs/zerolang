# chan/is_full x86-64 convention

- ABI: `rdi = head`, `rsi = tail`, `rdx = cap` (`u32`) -> `rax = full` (`0 | 1`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

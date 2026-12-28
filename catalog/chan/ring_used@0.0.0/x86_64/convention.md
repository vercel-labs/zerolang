# chan/ring_used x86-64 convention

- ABI: `rdi = head`, `rsi = tail`, `rdx = cap` (`u32`) -> `rax = used` (`-1 | 0..2147483647`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

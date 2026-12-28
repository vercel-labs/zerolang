# chan/ring_next_idx x86-64 convention

- ABI: `rdi = idx` (`u32`), `rsi = mask` (`u32`) -> `rax = next` (`u32`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.

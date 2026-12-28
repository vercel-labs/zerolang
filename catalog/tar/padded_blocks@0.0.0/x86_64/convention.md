# tar/padded_blocks x86-64 convention

- ABI: `rdi = size` (`u32`) -> `rax = blocks` (`0..8388608`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
